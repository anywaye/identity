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

	"github.com/anywaye/identity/internal/applications"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

var ErrNotFound = errors.New("tenant not found")

// DefaultKey is the seeded tenant every pre-tenant row was backfilled to.
const DefaultKey = "anywaye"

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
type Resolution struct {
	Tenant      Tenant
	Application applications.Application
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
