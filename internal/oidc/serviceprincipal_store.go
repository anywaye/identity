package oidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

// ServicePrincipal is an account-owned machine identity. Its secret is never
// read back: the row holds only a digest, and the plaintext exists in the API
// response that created or rotated it.
type ServicePrincipal struct {
	ID           id.UUID
	AccountID    id.UUID
	CreatedBy    id.UUID
	ClientID     string
	Name         string
	SecretDigest string
	Scopes       []string
	Audiences    []string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	LastUsedAt   *time.Time
	RevokedAt    *time.Time
}

// Active reports whether the principal may mint new tokens.
func (p ServicePrincipal) Active(now time.Time) bool {
	return p.RevokedAt == nil && now.Before(p.ExpiresAt)
}

// CreateServicePrincipalParams records a credential pair minted by the caller.
type CreateServicePrincipalParams struct {
	AccountID    id.UUID
	CreatedBy    id.UUID
	ClientID     string
	Name         string
	SecretDigest string
	Scopes       []string
	Audiences    []string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

const servicePrincipalColumns = `id, account_id, created_by, client_id, name, secret_digest, ` +
	`scopes, audiences, created_at, expires_at, last_used_at, revoked_at`

const scanServicePrincipalSQL = `SELECT ` + servicePrincipalColumns + ` FROM service_principals`

func scanServicePrincipal(row pgx.Row) (ServicePrincipal, error) {
	var p ServicePrincipal
	err := row.Scan(&p.ID, &p.AccountID, &p.CreatedBy, &p.ClientID, &p.Name, &p.SecretDigest,
		&p.Scopes, &p.Audiences, &p.CreatedAt, &p.ExpiresAt, &p.LastUsedAt, &p.RevokedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return p, ErrNotFound
		}
		return p, fmt.Errorf("oidc: scanning a service principal: %w", err)
	}
	return p, nil
}

// CreateServicePrincipal inserts a machine identity.
func (s *Store) CreateServicePrincipal(ctx context.Context, q db.Querier, p CreateServicePrincipalParams) (ServicePrincipal, error) {
	const query = `INSERT INTO service_principals
		(account_id, created_by, client_id, name, secret_digest, scopes, audiences, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING ` + servicePrincipalColumns
	created, err := scanServicePrincipal(q.QueryRow(ctx, query,
		p.AccountID, p.CreatedBy, p.ClientID, p.Name, p.SecretDigest, p.Scopes, p.Audiences, p.CreatedAt, p.ExpiresAt))
	if err != nil {
		return ServicePrincipal{}, fmt.Errorf("oidc: creating a service principal: %w", err)
	}
	return created, nil
}

// ServicePrincipalsForAccount lists an account's principals, newest first.
func (s *Store) ServicePrincipalsForAccount(ctx context.Context, q db.Querier, accountID id.UUID) ([]ServicePrincipal, error) {
	rows, err := q.Query(ctx, scanServicePrincipalSQL+` WHERE account_id = $1 ORDER BY created_at DESC, id DESC`, accountID)
	if err != nil {
		return nil, fmt.Errorf("oidc: listing service principals: %w", err)
	}
	defer rows.Close()
	out := []ServicePrincipal{}
	for rows.Next() {
		p, err := scanServicePrincipal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ServicePrincipalByID loads one principal scoped to its account.
func (s *Store) ServicePrincipalByID(ctx context.Context, q db.Querier, accountID, rowID id.UUID) (ServicePrincipal, error) {
	return scanServicePrincipal(q.QueryRow(ctx, scanServicePrincipalSQL+` WHERE account_id = $1 AND id = $2`, accountID, rowID))
}

// FindServicePrincipal resolves a presented credential pair. The caller must
// run this inside a tenancy.CredentialResolver carrying the digest, because the
// table's RLS policy only admits a row whose digest the caller proved it holds.
func (s *Store) FindServicePrincipal(ctx context.Context, q db.Querier, clientID, digest string) (ServicePrincipal, error) {
	return scanServicePrincipal(q.QueryRow(ctx, scanServicePrincipalSQL+` WHERE client_id = $1 AND secret_digest = $2`, clientID, digest))
}

// RevokeServicePrincipal marks a principal revoked. A revoked row stays owned
// by its original account and client ID; neither may ever be recycled.
func (s *Store) RevokeServicePrincipal(ctx context.Context, q db.Querier, accountID, rowID, by id.UUID, at time.Time, reason string) (ServicePrincipal, error) {
	const query = `UPDATE service_principals
		SET revoked_at = $3, revoked_by = $4, revoke_reason = $5
		WHERE account_id = $1 AND id = $2 AND revoked_at IS NULL
		RETURNING ` + servicePrincipalColumns
	p, err := scanServicePrincipal(q.QueryRow(ctx, query, accountID, rowID, at, by, reason))
	if err != nil {
		return ServicePrincipal{}, fmt.Errorf("oidc: revoking a service principal: %w", err)
	}
	return p, nil
}

// RotateServicePrincipalSecret replaces the digest; the old secret stops
// working at the next token request rather than at an arbitrary sweep.
func (s *Store) RotateServicePrincipalSecret(ctx context.Context, q db.Querier, accountID, rowID id.UUID, digest string, now time.Time) (ServicePrincipal, error) {
	const query = `UPDATE service_principals
		SET secret_digest = $3, last_used_at = $4
		WHERE account_id = $1 AND id = $2 AND revoked_at IS NULL
		RETURNING ` + servicePrincipalColumns
	p, err := scanServicePrincipal(q.QueryRow(ctx, query, accountID, rowID, digest, now))
	if err != nil {
		return ServicePrincipal{}, fmt.Errorf("oidc: rotating a service principal secret: %w", err)
	}
	return p, nil
}

// ServicePrincipalByClientID loads a principal by its declared client id. It is
// the read side of an idempotent provisioner: the row either exists or it does
// not, and the caller must say which account it is acting in (the table is
// protected with FORCE ROW LEVEL SECURITY) before calling.
func (s *Store) ServicePrincipalByClientID(ctx context.Context, q db.Querier, clientID string) (ServicePrincipal, error) {
	return scanServicePrincipal(q.QueryRow(ctx, scanServicePrincipalSQL+` WHERE client_id = $1`, clientID))
}
