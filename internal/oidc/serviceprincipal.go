package oidc

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

// AudienceBoax is the resource a machine tunnel service principal authenticates to.
// frps pins this audience, so every principal uses it rather than its own client
// ID; the principal is still identified by `sub` and `account_id`.
const AudienceBoax = "boax"

// AudienceBoaxSession is the audience for per-sandbox session tunnels. The
// token additionally carries the sandbox id it was minted for.
const AudienceBoaxSession = "boax-session"

// AudienceHarness is the resource a diagnostics service principal authenticates
// to. It is the audience downstream investigation tooling verifies, with the
// account bound into the token by account_id.
const AudienceHarness = "harness"

// AudienceGateway is the resource the public gateway verifies. A service
// principal registered with it can call gateway routes with its own account
// identity, including POST /v1/feedback with the feedback:write scope.
const AudienceGateway = "gateway"

const (
	servicePrincipalDefaultTTL = 90 * 24 * time.Hour
	servicePrincipalMinTTL     = time.Hour
	servicePrincipalMaxTTL     = 365 * 24 * time.Hour
)

// ServicePrincipalStore is the slice of Store the machine-identity use cases need.
type ServicePrincipalStore interface {
	CreateServicePrincipal(ctx context.Context, q db.Querier, p CreateServicePrincipalParams) (ServicePrincipal, error)
	ServicePrincipalsForAccount(ctx context.Context, q db.Querier, accountID id.UUID) ([]ServicePrincipal, error)
	ServicePrincipalByID(ctx context.Context, q db.Querier, accountID, rowID id.UUID) (ServicePrincipal, error)
	RevokeServicePrincipal(ctx context.Context, q db.Querier, accountID, rowID, by id.UUID, at time.Time, reason string) (ServicePrincipal, error)
	RotateServicePrincipalSecret(ctx context.Context, q db.Querier, accountID, rowID id.UUID, digest string, now time.Time) (ServicePrincipal, error)
}

// ServicePrincipalService owns the lifecycle of non-human account identities.
type ServicePrincipalService struct {
	uow    UnitOfWork
	store  ServicePrincipalStore
	events EventAppender
	clk    clock.Clock
	read   db.QuerierSource
}

func NewServicePrincipalService(
	uow UnitOfWork,
	store ServicePrincipalStore,
	events EventAppender,
	clk clock.Clock,
	read db.QuerierSource,
) *ServicePrincipalService {
	return &ServicePrincipalService{uow: uow, store: store, events: events, clk: clk, read: read}
}

// CreateServicePrincipalInput is a request from an account owner.
type CreateServicePrincipalInput struct {
	AccountID id.UUID
	CreatedBy id.UUID
	Name      string
	Scopes    []string
	Audiences []string
	TTL       time.Duration
}

// CreatedServicePrincipal carries the one-time secret. Nothing else returns it.
type CreatedServicePrincipal struct {
	Principal ServicePrincipal
	Secret    string
}

// Create validates before the transaction, then writes the row and its event
// in one unit of work. A principal with no scopes or no audience is refused: a
// machine identity that can do nothing is not a useful credential, and a token
// without an audience can be replayed anywhere.
func (s *ServicePrincipalService) Create(ctx context.Context, in CreateServicePrincipalInput) (CreatedServicePrincipal, error) {
	if in.AccountID.IsZero() || in.CreatedBy.IsZero() {
		return CreatedServicePrincipal{}, ErrNotFound
	}
	name := strings.TrimSpace(in.Name)
	if err := validateName(name); err != nil {
		return CreatedServicePrincipal{}, err
	}
	scopes := slices.Clone(in.Scopes)
	if len(scopes) == 0 {
		return CreatedServicePrincipal{}, fieldErr("scopes", CodeRequired)
	}
	for _, scope := range scopes {
		if scope != ScopeTunnelsWrite && scope != ScopeDiagnosticsRead && scope != ScopeFeedbackWrite {
			return CreatedServicePrincipal{}, fieldErr("scopes", CodeUnsupported)
		}
	}
	// A diagnostics credential is read-only, so a principal holding the write
	// scope as well would mint a token whose scope string advertises a write
	// beside the read. Refuse the combination here rather than rely on a
	// downstream verifier to notice the read-only scope was not the whole story.
	if slices.Contains(scopes, ScopeDiagnosticsRead) && slices.Contains(scopes, ScopeTunnelsWrite) {
		return CreatedServicePrincipal{}, fieldErr("scopes", CodeUnsupported)
	}
	audiences := slices.Clone(in.Audiences)
	if len(audiences) == 0 {
		return CreatedServicePrincipal{}, fieldErr("audiences", CodeRequired)
	}
	for _, audience := range audiences {
		if audience != AudienceBoax && audience != AudienceBoaxSession && audience != AudienceHarness && audience != AudienceGateway {
			return CreatedServicePrincipal{}, fieldErr("audiences", CodeUnsupported)
		}
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = servicePrincipalDefaultTTL
	}
	if ttl < servicePrincipalMinTTL || ttl > servicePrincipalMaxTTL {
		return CreatedServicePrincipal{}, fieldErr("ttl", CodeOutOfRange)
	}
	clientID, secret, err := NewClientCredentials()
	if err != nil {
		return CreatedServicePrincipal{}, err
	}
	now := s.clk.Now()

	var out CreatedServicePrincipal
	err = s.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		p, err := s.store.CreateServicePrincipal(ctx, q, CreateServicePrincipalParams{
			AccountID:    in.AccountID,
			CreatedBy:    in.CreatedBy,
			ClientID:     clientID,
			Name:         name,
			SecretDigest: SecretDigest(secret),
			Scopes:       scopes,
			Audiences:    audiences,
			CreatedAt:    now,
			ExpiresAt:    now.Add(ttl),
		})
		if err != nil {
			return err
		}
		event, err := outbox.NewServicePrincipalCreated(now, p.ID, in.AccountID, p.ClientID, p.Scopes, p.Audiences, in.CreatedBy)
		if err != nil {
			return err
		}
		if err := s.events.Append(ctx, q, event); err != nil {
			return err
		}
		out = CreatedServicePrincipal{Principal: p, Secret: secret}
		return nil
	})
	return out, err
}

func (s *ServicePrincipalService) List(ctx context.Context, accountID id.UUID) ([]ServicePrincipal, error) {
	if accountID.IsZero() {
		return nil, ErrNotFound
	}
	return s.store.ServicePrincipalsForAccount(ctx, s.read.Queryer(), accountID)
}

func (s *ServicePrincipalService) Get(ctx context.Context, accountID, rowID id.UUID) (ServicePrincipal, error) {
	if accountID.IsZero() || rowID.IsZero() {
		return ServicePrincipal{}, ErrNotFound
	}
	p, err := s.store.ServicePrincipalByID(ctx, s.read.Queryer(), accountID, rowID)
	if err != nil {
		return ServicePrincipal{}, err
	}
	if p.AccountID != accountID {
		return ServicePrincipal{}, fmt.Errorf("%w: no service principal with that id in this account", ErrNotFound)
	}
	return p, nil
}

// Revoke stops new grants. Tokens already issued stay cryptographically valid
// until exp because the grant mints stateless JWTs; the API and audit log state
// this, and no sweep pretends otherwise.
func (s *ServicePrincipalService) Revoke(ctx context.Context, accountID, rowID, by id.UUID, reason string) (ServicePrincipal, error) {
	if accountID.IsZero() || rowID.IsZero() || by.IsZero() {
		return ServicePrincipal{}, ErrNotFound
	}
	now := s.clk.Now()
	var out ServicePrincipal
	err := s.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		existing, err := s.store.ServicePrincipalByID(ctx, q, accountID, rowID)
		if err != nil {
			return err
		}
		if existing.AccountID != accountID {
			return fmt.Errorf("%w: no service principal with that id in this account", ErrNotFound)
		}
		revoked, err := s.store.RevokeServicePrincipal(ctx, q, accountID, rowID, by, now, reason)
		if err != nil {
			return err
		}
		event, err := outbox.NewServicePrincipalRevoked(now, revoked.ID, accountID, revoked.ClientID, by)
		if err != nil {
			return err
		}
		if err := s.events.Append(ctx, q, event); err != nil {
			return err
		}
		out = revoked
		return nil
	})
	return out, err
}

// Rotate replaces the secret in one transaction. The new plaintext is returned
// once; the old digest is gone, so its next token request is refused.
func (s *ServicePrincipalService) Rotate(ctx context.Context, accountID, rowID, by id.UUID) (CreatedServicePrincipal, error) {
	if accountID.IsZero() || rowID.IsZero() || by.IsZero() {
		return CreatedServicePrincipal{}, ErrNotFound
	}
	_, secret, err := NewClientCredentials()
	if err != nil {
		return CreatedServicePrincipal{}, err
	}
	now := s.clk.Now()
	var out CreatedServicePrincipal
	err = s.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		existing, err := s.store.ServicePrincipalByID(ctx, q, accountID, rowID)
		if err != nil {
			return err
		}
		if existing.AccountID != accountID || !existing.Active(now) {
			return fmt.Errorf("%w: no active service principal with that id in this account", ErrNotFound)
		}
		rotated, err := s.store.RotateServicePrincipalSecret(ctx, q, accountID, rowID, SecretDigest(secret), now)
		if err != nil {
			return err
		}
		event, err := outbox.NewServicePrincipalRotated(now, rotated.ID, accountID, rotated.ClientID, by)
		if err != nil {
			return err
		}
		if err := s.events.Append(ctx, q, event); err != nil {
			return err
		}
		out = CreatedServicePrincipal{Principal: rotated, Secret: secret}
		return nil
	})
	return out, err
}
