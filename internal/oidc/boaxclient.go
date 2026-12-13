package oidc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

// BoaxClientID is the fixed client id of the machine identity BOAX authenticates
// as. It is a declared constant, not a generated value: BOAX's config carries it
// as servicePrincipalId, and a generated id would make every deploy a new
// registration.
const BoaxClientID = "boax"

// boaxClientName is the row's display name. The one-live-name-per-account index
// means a second principal in the owning account cannot quietly claim the same
// name.
const boaxClientName = "BOAX tunnels"

var (
	// ErrBoaxClientDisabled is the refusal for a provisioning call with no
	// injected secret. An absent secret means the deployment does not run this
	// client; it never means "create a row with an empty credential".
	ErrBoaxClientDisabled = errors.New("boax client provisioning is disabled: no client secret was injected")

	// ErrBoaxClientInvalid names a spec that cannot own a credential.
	ErrBoaxClientInvalid = errors.New("boax client provisioning needs an owning account and creator")

	// ErrBoaxClientInactive refuses to revive a revoked or expired principal.
	// Resurrecting one is how a credential everybody thought was dead comes
	// back; the fix is a new registration, not this idempotent path.
	ErrBoaxClientInactive = errors.New("the boax client is revoked or expired; register a new one instead")

	// ErrBoaxClientAttributesMismatch refuses to overwrite a row that already
	// owns client_id boax but was declared with different scopes or audiences.
	ErrBoaxClientAttributesMismatch = errors.New("the existing boax client has different scopes or audiences")
)

// BoaxClientSpec is the declared configuration of the BOAX machine identity.
//
// Only the secret and the two owning ids come from the deployment. The client
// id, audience, scope, name and lifetime are the contract below and are not
// configurable: a value that could be typed differently is a value that will
// eventually be typed differently, and BOAX then mints a token nothing accepts.
type BoaxClientSpec struct {
	AccountID id.UUID
	CreatedBy id.UUID
	Secret    string
}

// DefaultBoaxClientSpec fills the contract around an injected secret.
func DefaultBoaxClientSpec(accountID, createdBy id.UUID, secret string) BoaxClientSpec {
	return BoaxClientSpec{AccountID: accountID, CreatedBy: createdBy, Secret: secret}
}

func (s BoaxClientSpec) validate() error {
	switch {
	case s.Secret == "":
		return ErrBoaxClientDisabled
	case s.AccountID.IsZero() || s.CreatedBy.IsZero():
		return ErrBoaxClientInvalid
	default:
		return nil
	}
}

// ProvisionResult says which write, if any, an Ensure call made. Created and
// Rotated are mutually exclusive; neither means the row already matched.
type ProvisionResult struct {
	Principal ServicePrincipal
	Created   bool
	Rotated   bool
}

// BoaxClientStore is the slice of Store the provisioner needs. It is an
// interface so a mismatch at the exact read or write can be programmed in a
// test without a database, and so the provisioner never sees the rest of the
// store's surface.
type BoaxClientStore interface {
	ServicePrincipalByClientID(ctx context.Context, q db.Querier, clientID string) (ServicePrincipal, error)
	CreateServicePrincipal(ctx context.Context, q db.Querier, p CreateServicePrincipalParams) (ServicePrincipal, error)
	RotateServicePrincipalSecret(ctx context.Context, q db.Querier, accountID, rowID id.UUID, digest string, now time.Time) (ServicePrincipal, error)
}

// BoaxClientProvisioner ensures one declared machine identity exists in the
// database. Unlike ServicePrincipalService.Create, which mints a random id and
// hands the secret back once, this path is a deploy step: the id and the secret
// are fixed by configuration, so the same call can be made on every deploy.
type BoaxClientProvisioner struct {
	uow    UnitOfWork
	store  BoaxClientStore
	events EventAppender
	clk    clock.Clock
}

func NewBoaxClientProvisioner(
	uow UnitOfWork,
	store BoaxClientStore,
	events EventAppender,
	clk clock.Clock,
) *BoaxClientProvisioner {
	return &BoaxClientProvisioner{uow: uow, store: store, events: events, clk: clk}
}

// Ensure converges the row on spec.
//
// Three outcomes and no silent fourth: a missing row is created; a live row
// with the same attributes and a different secret is rotated (the operator put
// a new value in the Secret, which is how a rotation reaches this service); a
// live row that already matches is left alone. A revoked or expired row, or one
// whose declared attributes drifted, is a refusal — this path never widens a
// credential or brings a dead one back.
//
// The account identity is set inside the transaction before the read:
// service_principals is protected with FORCE ROW LEVEL SECURITY, so the owner
// role reads zero rows until it says which account it is acting in. This is the
// same seam a migration uses for any protected table, not a bypass.
func (p *BoaxClientProvisioner) Ensure(ctx context.Context, spec BoaxClientSpec) (ProvisionResult, error) {
	if err := spec.validate(); err != nil {
		return ProvisionResult{}, err
	}

	digest := SecretDigest(spec.Secret)
	now := p.clk.Now()
	var out ProvisionResult

	err := p.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		if _, err := q.Exec(ctx, `select anywaye.begin_account($1)`, spec.AccountID); err != nil {
			return fmt.Errorf("oidc: setting the account for BOAX provisioning: %w", err)
		}

		existing, err := p.store.ServicePrincipalByClientID(ctx, q, BoaxClientID)
		switch {
		case err == nil:
			if !existing.Active(now) {
				return ErrBoaxClientInactive
			}
			if !slices.Equal(existing.Audiences, boaxAudiences()) || !slices.Equal(existing.Scopes, boaxScopes()) {
				return ErrBoaxClientAttributesMismatch
			}
			if existing.SecretDigest != digest {
				rotated, err := p.store.RotateServicePrincipalSecret(ctx, q, spec.AccountID, existing.ID, digest, now)
				if err != nil {
					return fmt.Errorf("oidc: rotating the boax client secret: %w", err)
				}
				event, err := outbox.NewServicePrincipalRotated(now, rotated.ID, spec.AccountID, rotated.ClientID, spec.CreatedBy)
				if err != nil {
					return err
				}
				if err := p.events.Append(ctx, q, event); err != nil {
					return err
				}
				out = ProvisionResult{Principal: rotated, Rotated: true}
				return nil
			}
			out = ProvisionResult{Principal: existing}
			return nil

		case errors.Is(err, ErrNotFound):
			// Fall through to creation below.

		default:
			return err
		}

		created, err := p.store.CreateServicePrincipal(ctx, q, CreateServicePrincipalParams{
			AccountID:    spec.AccountID,
			CreatedBy:    spec.CreatedBy,
			ClientID:     BoaxClientID,
			Name:         boaxClientName,
			SecretDigest: digest,
			Scopes:       boaxScopes(),
			Audiences:    boaxAudiences(),
			CreatedAt:    now,
			ExpiresAt:    now.Add(servicePrincipalMaxTTL),
		})
		if err != nil {
			return fmt.Errorf("oidc: creating the boax client: %w", err)
		}
		event, err := outbox.NewServicePrincipalCreated(now, created.ID, spec.AccountID, created.ClientID,
			created.Scopes, created.Audiences, spec.CreatedBy)
		if err != nil {
			return err
		}
		if err := p.events.Append(ctx, q, event); err != nil {
			return err
		}
		out = ProvisionResult{Principal: created, Created: true}
		return nil
	})
	if err != nil {
		return ProvisionResult{}, err
	}
	return out, nil
}

func boaxScopes() []string { return []string{ScopeTunnelsWrite} }

// boaxAudiences includes the per-sandbox session audience alongside the shared
// relay's. BOAX asks for one or the other in the audience form field; both are
// registered on this one client id, and only AudienceBoaxSession binds a
// sandbox_id claim. See ClientCredentialsTokenRequest.
func boaxAudiences() []string { return []string{AudienceBoax, AudienceBoaxSession} }
