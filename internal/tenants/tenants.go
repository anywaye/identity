// Package tenants owns the Auth0-style isolation boundary: every project —
// own or external — is an equal tenant row, and applications, users, sessions,
// connected accounts and recovery tokens all belong to exactly one tenant.
package tenants

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/users"
)

var (
	ErrNotFound = errors.New("tenant not found")

	// ErrUnknownApplication means a request named an application key that is not
	// in the applications registry. There is no fallback to another tenant.
	ErrUnknownApplication = errors.New("unknown application")

	// ErrApplicationMismatch means a request's application key and its domain
	// resolve to two different applications, so no single tenant owns it.
	ErrApplicationMismatch = errors.New("application does not match its domain")

	// ErrTenantMismatch means a presented credential belongs to a different
	// tenant from the one this request resolved to.
	ErrTenantMismatch = errors.New("credential belongs to a different tenant")
)

// DefaultKey is the seeded tenant every pre-tenant row was backfilled to.
const DefaultKey = "anywaye"

// DefaultTenantID is the id of the seeded 'anywaye' tenant from migration 00046.
// It is parsed from applications.DefaultTenantID so the two cannot drift.
func DefaultTenantID() id.UUID { return users.DefaultTenantID() }

// DefaultResolution is the backward-compatible resolution for a caller that
// names no application and whose host matches no registered application. It is
// a value, not a global, and it names the default tenant explicitly.
func DefaultResolution() Resolution {
	return Resolution{Tenant: Tenant{ID: DefaultTenantID(), Key: DefaultKey, Name: "Anywaye"}}
}

type contextKey struct{}

// WithResolution attaches the request's resolved tenant and application to ctx.
// It is request-scoped rather than a global: two concurrent requests in two
// tenants never share a resolution.
func WithResolution(ctx context.Context, res Resolution) context.Context {
	return context.WithValue(ctx, contextKey{}, res)
}

// FromContext reads back the resolution a request resolved to.
func FromContext(ctx context.Context) (Resolution, bool) {
	res, ok := ctx.Value(contextKey{}).(Resolution)
	return res, ok
}

// TenantIDFromContext is the tenant this call acts in. A context with no
// resolution — a direct service call from a test or an operator command — uses
// the seeded default tenant explicitly, never a column DEFAULT.
func TenantIDFromContext(ctx context.Context) id.UUID {
	if res, ok := FromContext(ctx); ok && !res.Tenant.ID.IsZero() {
		return res.Tenant.ID
	}
	return DefaultTenantID()
}

// Tenant is one isolation boundary on this identity instance.
type Tenant struct {
	ID        id.UUID
	Key       string
	Name      string
	CreatedAt string
}

// Resolution is the tenant an application belongs to, and the application
// itself. Both sides of an application key's identity are read in one join so
// a caller cannot resolve a key against one tenant and act in another.
// Application is the tenant-owned application row needed for a resolution.
// It is a local value type rather than applications.Application so that this
// boundary package stays a leaf: internal/config reaches applications and
// imports the packages that need tenant resolution.
type Application struct {
	ID                   id.UUID
	TenantID             id.UUID
	Key                  string
	Name                 string
	Kind                 string
	Domain               string
	AllowedRedirectBases []string
	CreatedAt            string
}

type Resolution struct {
	Tenant      Tenant
	Application Application
}

// Resolver resolves application keys to their tenant and application.
type Resolver struct {
	pool db.Pool
}

// NewResolver wires the resolver. A nil pool is a supported absent-database
// state: ResolveByApplicationKey then refuses with ErrNotFound.
func NewResolver(pool db.Pool) *Resolver { return &Resolver{pool: pool} }

// ResolveByApplicationKey returns the tenant and application behind key.
//
// The join is on applications.tenant_id, which is NOT NULL and references
// tenants(id) since migration 00046, so an application always resolves to
// exactly one tenant. A missing key and an empty key are both ErrNotFound:
// there is no default-tenant fallback for a key nobody registered.
func (r *Resolver) ResolveByApplicationKey(ctx context.Context, q db.Querier, key string) (Resolution, error) {
	if r == nil || key == "" {
		return Resolution{}, ErrNotFound
	}
	if q == nil {
		if r.pool == nil {
			return Resolution{}, ErrNotFound
		}
		q = db.Direct{Pool: r.pool}.Queryer()
	}

	const query = `
SELECT tenants.id, tenants.key, tenants.name, tenants.created_at,
       applications.id, applications.tenant_id, applications.key,
       applications.name, applications.kind, applications.domain,
       applications.allowed_redirect_bases, applications.created_at
  FROM applications
  JOIN tenants ON tenants.id = applications.tenant_id
 WHERE applications.key = $1`

	var res Resolution
	var tenantCreated, appCreated time.Time
	var bases []string
	err := q.QueryRow(ctx, query, key).Scan(
		&res.Tenant.ID, &res.Tenant.Key, &res.Tenant.Name, &tenantCreated,
		&res.Application.ID, &res.Application.TenantID, &res.Application.Key,
		&res.Application.Name, &res.Application.Kind, &res.Application.Domain,
		&bases, &appCreated,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Resolution{}, ErrNotFound
		}
		return Resolution{}, fmt.Errorf("resolving application %q with its tenant: %w", key, err)
	}
	res.Tenant.CreatedAt = tenantCreated.UTC().Format(time.RFC3339)
	res.Application.CreatedAt = appCreated.UTC().Format(time.RFC3339)
	if bases == nil {
		bases = []string{}
	}
	res.Application.AllowedRedirectBases = bases
	return res, nil
}

const applicationJoin = `
SELECT tenants.id, tenants.key, tenants.name, tenants.created_at,
       applications.id, applications.tenant_id, applications.key,
       applications.name, applications.kind, applications.domain,
       applications.allowed_redirect_bases, applications.created_at
  FROM applications
  JOIN tenants ON tenants.id = applications.tenant_id
 WHERE applications.domain = $1`

// ResolveByDomain returns the tenant and application whose registered domain
// matches host. No match is ErrNotFound: a request host that names no
// application is not an error, it falls back to the default tenant.
func (r *Resolver) ResolveByDomain(ctx context.Context, q db.Querier, host string) (Resolution, error) {
	if r == nil || host == "" {
		return Resolution{}, ErrNotFound
	}
	if q == nil {
		if r.pool == nil {
			return Resolution{}, ErrNotFound
		}
		q = db.Direct{Pool: r.pool}.Queryer()
	}

	var res Resolution
	var tenantCreated, appCreated time.Time
	var bases []string
	err := q.QueryRow(ctx, applicationJoin, host).Scan(
		&res.Tenant.ID, &res.Tenant.Key, &res.Tenant.Name, &tenantCreated,
		&res.Application.ID, &res.Application.TenantID, &res.Application.Key,
		&res.Application.Name, &res.Application.Kind, &res.Application.Domain,
		&bases, &appCreated,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Resolution{}, ErrNotFound
		}
		return Resolution{}, fmt.Errorf("resolving application domain %q with its tenant: %w", host, err)
	}
	res.Tenant.CreatedAt = tenantCreated.UTC().Format(time.RFC3339)
	res.Application.CreatedAt = appCreated.UTC().Format(time.RFC3339)
	if bases == nil {
		bases = []string{}
	}
	res.Application.AllowedRedirectBases = bases
	return res, nil
}

// ResolveRequest resolves one request's tenant and application.
//
// An explicit application key wins: an unknown key is refused with
// ErrUnknownApplication, never mapped to the default tenant. If the request's
// host or Origin domain resolves to a DIFFERENT application, the two disagree
// and ErrApplicationMismatch is returned rather than guessing which one the
// caller meant.
//
// With no key, a registered domain selects its application and tenant. When
// neither names an application, DefaultResolution keeps pre-tenant callers
// working explicitly in the default tenant.
func (r *Resolver) ResolveRequest(ctx context.Context, q db.Querier, key, domain string) (Resolution, error) {
	if r == nil {
		return DefaultResolution(), nil
	}
	if key != "" {
		res, err := r.ResolveByApplicationKey(ctx, q, key)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return Resolution{}, ErrUnknownApplication
			}
			return Resolution{}, err
		}
		if domain != "" {
			byDomain, err := r.ResolveByDomain(ctx, q, domain)
			if err == nil && byDomain.Application.Key != res.Application.Key {
				return Resolution{}, ErrApplicationMismatch
			}
			if err != nil && !errors.Is(err, ErrNotFound) {
				return Resolution{}, err
			}
		}
		return res, nil
	}
	if domain != "" {
		res, err := r.ResolveByDomain(ctx, q, domain)
		if err == nil {
			return res, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return Resolution{}, err
		}
	}
	return DefaultResolution(), nil
}
