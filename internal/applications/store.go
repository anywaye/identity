package applications

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/anywaye/identity/internal/platform/db"
)

var errNoRows = pgx.ErrNoRows

// Store is the applications table.
type Store struct {
	pool db.Pool
}

// NewStore returns a Store backed by pool.
func NewStore(pool db.Pool) *Store { return &Store{pool: pool} }

const applicationColumns = "id, tenant_id, key, name, kind, domain, allowed_redirect_bases, created_at"

func scanApplication(scan func(...any) error) (Application, error) {
	var a Application
	var createdAt time.Time
	if err := scan(&a.ID, &a.TenantID, &a.Key, &a.Name, &a.Kind, &a.Domain,
		&a.AllowedRedirectBases, &createdAt); err != nil {
		return Application{}, err
	}
	a.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	if a.AllowedRedirectBases == nil {
		a.AllowedRedirectBases = []string{}
	}
	return a, nil
}

// ByKey looks an application up by its key. Returns ErrNotFound when absent.
func (s *Store) ByKey(ctx context.Context, q db.Querier, key string) (Application, error) {
	query := "SELECT " + applicationColumns + " FROM applications WHERE key = $1"

	a, err := scanApplication(q.QueryRow(ctx, query, key).Scan)
	if err != nil {
		if errors.Is(err, errNoRows) {
			return Application{}, ErrNotFound
		}
		return Application{}, fmt.Errorf("looking up application %q: %w", key, err)
	}
	return a, nil
}

// List returns all applications.
func (s *Store) List(ctx context.Context, q db.Querier) ([]Application, error) {
	query := "SELECT " + applicationColumns + " FROM applications ORDER BY key"
	rows, err := q.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("listing applications: %w", err)
	}
	defer rows.Close()

	var out []Application
	for rows.Next() {
		a, err := scanApplication(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("scanning application: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating applications: %w", err)
	}
	return out, nil
}

// ListKeys returns all registered application keys.
func (s *Store) ListKeys(ctx context.Context, q db.Querier) ([]string, error) {
	query := "SELECT key FROM applications ORDER BY key"
	rows, err := q.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("listing application keys: %w", err)
	}
	defer rows.Close()

	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("scanning application key: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating application keys: %w", err)
	}
	return keys, nil
}

// TenantExists reports whether a tenant with this id exists.
func (s *Store) TenantExists(ctx context.Context, q db.Querier, tenantID string) (bool, error) {
	var exists bool
	if err := q.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)", tenantID).Scan(&exists); err != nil {
		return false, fmt.Errorf("checking tenant %s: %w", tenantID, err)
	}
	return exists, nil
}
