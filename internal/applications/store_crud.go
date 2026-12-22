package applications

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/anywaye/identity/internal/platform/db"
)

// Create inserts a new application.
func (s *Store) Create(ctx context.Context, q db.Querier, in CreateInput) (Application, error) {
	const query = `INSERT INTO applications (tenant_id, key, name, kind, domain, allowed_redirect_bases)
	               VALUES ($1, $2, $3, $4, $5, $6) RETURNING ` + applicationColumns
	a, err := scanApplication(q.QueryRow(ctx, query,
		in.TenantID, in.Key, in.Name, in.Kind, in.Domain, in.AllowedRedirectBases).Scan)
	if err != nil {
		if isUniqueViolation(err) {
			return Application{}, ErrKeyTaken
		}
		return Application{}, fmt.Errorf("creating application: %w", err)
	}
	return a, nil
}

// Update modifies name, kind, domain and allowed_redirect_bases for the
// application with the given key. Its tenant_id is deliberately not writable.
func (s *Store) Update(ctx context.Context, q db.Querier, key string, in UpdateInput) (Application, error) {
	const query = `UPDATE applications
	                  SET name = $2, kind = $3, domain = $4, allowed_redirect_bases = $5
	                WHERE key = $1 RETURNING ` + applicationColumns
	a, err := scanApplication(q.QueryRow(ctx, query,
		key, in.Name, in.Kind, in.Domain, in.AllowedRedirectBases).Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Application{}, ErrNotFound
		}
		return Application{}, fmt.Errorf("updating application %q: %w", key, err)
	}
	return a, nil
}

// Delete removes the application with the given key.
func (s *Store) Delete(ctx context.Context, q db.Querier, key string) error {
	const query = `DELETE FROM applications WHERE key = $1`
	ct, err := q.Exec(ctx, query, key)
	if err != nil {
		return fmt.Errorf("deleting application %q: %w", key, err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return false
}
