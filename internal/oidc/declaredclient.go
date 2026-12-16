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

// DeclaredClient is the fixed contract of a machine identity a deploy step
// provisions. The client id, display name, scopes and audiences are code facts
// supplied by the caller's declaration, never values read from the environment:
// a configurable scope is a scope that will eventually be widened by a typo.
type DeclaredClient struct {
	ClientID  string
	Name      string
	Scopes    []string
	Audiences []string
}

// DeclaredClientSpec is the deployment-supplied part of a declared client: the
// owning account, the user recorded as creator and the injected secret.
type DeclaredClientSpec struct {
	AccountID id.UUID
	CreatedBy id.UUID
	Secret    string
}

var (
	// ErrDeclaredClientDisabled is the refusal for a provisioning call with no
	// injected secret. Absence means the deployment does not run this client;
	// it never means "create a row with an empty credential".
	ErrDeclaredClientDisabled = errors.New("declared client provisioning is disabled: no client secret was injected")

	// ErrDeclaredClientInvalid names a spec that cannot own a credential.
	ErrDeclaredClientInvalid = errors.New("declared client provisioning needs an owning account and creator")

	// ErrDeclaredClientInactive refuses to revive a revoked or expired principal.
	// Resurrecting one is how a credential everybody thought was dead comes
	// back; the fix is a new registration, not this idempotent path.
	ErrDeclaredClientInactive = errors.New("the declared client is revoked or expired; register a new one instead")

	// ErrDeclaredClientAttributesMismatch refuses to overwrite a row that owns
	// the client id but was declared with different scopes or audiences.
	ErrDeclaredClientAttributesMismatch = errors.New("the existing declared client has different scopes or audiences")
)

func (s DeclaredClientSpec) validate() error {
	switch {
	case s.Secret == "":
		return ErrDeclaredClientDisabled
	case s.AccountID.IsZero() || s.CreatedBy.IsZero():
		return ErrDeclaredClientInvalid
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

// DeclaredClientStore is the slice of Store a provisioner needs. It is an
// interface so a mismatch at the exact read or write can be programmed in a
// test without a database, and so the provisioner never sees the rest of the
// store's surface.
type DeclaredClientStore interface {
	ServicePrincipalByClientID(ctx context.Context, q db.Querier, clientID string) (ServicePrincipal, error)
	CreateServicePrincipal(ctx context.Context, q db.Querier, p CreateServicePrincipalParams) (ServicePrincipal, error)
	RotateServicePrincipalSecret(ctx context.Context, q db.Querier, accountID, rowID id.UUID, digest string, now time.Time) (ServicePrincipal, error)
}

// DeclaredClientProvisioner ensures one declared machine identity exists.
// Unlike ServicePrincipalService.Create, which mints a random id and hands the
// secret back once, this path is a deploy step: the id and the secret are fixed
// by configuration, so the same call can be made on every deploy.
//
// Both the tunnel client and the diagnostics client use this one implementation
// so a fix to rotation or to drift detection lands for both. They share the
// outbox ledger too: the events below are the service principal's own created
// and rotated events, not a second record of the same write.
type DeclaredClientProvisioner struct {
	declared DeclaredClient
	uow      UnitOfWork
	store    DeclaredClientStore
	events   EventAppender
	clk      clock.Clock
}

func NewDeclaredClientProvisioner(
	declared DeclaredClient,
	uow UnitOfWork,
	store DeclaredClientStore,
	events EventAppender,
	clk clock.Clock,
) *DeclaredClientProvisioner {
	declared.Scopes = slices.Clone(declared.Scopes)
	declared.Audiences = slices.Clone(declared.Audiences)
	return &DeclaredClientProvisioner{declared: declared, uow: uow, store: store, events: events, clk: clk}
}

// Ensure converges the row on the declaration and spec.
//
// Three outcomes and no silent fourth: a missing row is created; a live row
// with the declared attributes and a different secret is rotated (the operator
// put a new value in the Secret, which is how a rotation reaches this service);
// a live row that already matches is left alone. A revoked or expired row, or
// one whose declared attributes drifted, is a refusal — this path never widens
// a credential or brings a dead one back.
//
// The account identity is set inside the transaction before the read:
// service_principals is protected with FORCE ROW LEVEL SECURITY, so the owner
// role reads zero rows until it says which account it is acting in. This is the
// same seam a migration uses for any protected table, not a bypass.
func (p *DeclaredClientProvisioner) Ensure(ctx context.Context, spec DeclaredClientSpec) (ProvisionResult, error) {
	if err := spec.validate(); err != nil {
		return ProvisionResult{}, err
	}

	digest := SecretDigest(spec.Secret)
	now := p.clk.Now()
	var out ProvisionResult

	err := p.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		if _, err := q.Exec(ctx, `select anywaye.begin_account($1)`, spec.AccountID); err != nil {
			return fmt.Errorf("oidc: setting the account for declared client provisioning: %w", err)
		}

		existing, err := p.store.ServicePrincipalByClientID(ctx, q, p.declared.ClientID)
		switch {
		case err == nil:
			if !existing.Active(now) {
				return ErrDeclaredClientInactive
			}
			if !slices.Equal(existing.Audiences, p.declared.Audiences) || !slices.Equal(existing.Scopes, p.declared.Scopes) {
				return ErrDeclaredClientAttributesMismatch
			}
			if existing.SecretDigest != digest {
				rotated, err := p.store.RotateServicePrincipalSecret(ctx, q, spec.AccountID, existing.ID, digest, now)
				if err != nil {
					return fmt.Errorf("oidc: rotating the %s client secret: %w", p.declared.ClientID, err)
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
			ClientID:     p.declared.ClientID,
			Name:         p.declared.Name,
			SecretDigest: digest,
			Scopes:       slices.Clone(p.declared.Scopes),
			Audiences:    slices.Clone(p.declared.Audiences),
			CreatedAt:    now,
			ExpiresAt:    now.Add(servicePrincipalMaxTTL),
		})
		if err != nil {
			return fmt.Errorf("oidc: creating the %s client: %w", p.declared.ClientID, err)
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
