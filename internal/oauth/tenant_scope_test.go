package oauth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

type recordingQuerier struct {
	sql   string
	args  []any
	row   pgx.Row
	pages pgx.Rows
}

func (q *recordingQuerier) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	q.sql, q.args = sql, args
	return pgconn.CommandTag{}, nil
}
func (q *recordingQuerier) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.sql, q.args = sql, args
	return q.pages, nil
}
func (q *recordingQuerier) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q.sql, q.args = sql, args
	return q.row
}

var _ db.Querier = (*recordingQuerier)(nil)

type stubRow struct{ err error }

func (r stubRow) Scan(...any) error { return r.err }

func TestOAuthStoreScopesEveryStatementToTheTenant(t *testing.T) {
	tenantID, accountID, userID := id.MustNew(), id.MustNew(), id.MustNew()
	s := NewStore(nil)
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}

	if _, err := s.Create(context.Background(), q, NewAccount{
		TenantID: tenantID, UserID: userID, Provider: "google", ProviderUID: "uid-1",
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("Create = %v, want the row scan to run", err)
	}
	if !strings.Contains(q.sql, "INSERT INTO connected_accounts (tenant_id, user_id, provider") || q.args[0] != tenantID {
		t.Errorf("Create SQL %q args %v do not insert tenant_id", q.sql, q.args)
	}

	if _, err := s.ByProviderUID(context.Background(), q, tenantID, "google", "uid-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ByProviderUID = %v, want ErrNotFound", err)
	}
	if !strings.Contains(q.sql, "FROM connected_accounts WHERE tenant_id = $1 AND provider = $2 AND provider_uid = $3") ||
		len(q.args) != 3 || q.args[0] != tenantID {
		t.Errorf("ByProviderUID SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if err := s.RefreshTokens(context.Background(), q, tenantID, accountID, StoredTokens{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RefreshTokens = %v, want ErrNotFound", err)
	}
	if !strings.Contains(q.sql, "WHERE id = $1 AND tenant_id = $2") || q.args[1] != tenantID {
		t.Errorf("RefreshTokens SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}
}

func TestOAuthStoreRefusesAZeroTenant(t *testing.T) {
	s := NewStore(nil)
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}

	if _, err := s.Create(context.Background(), q, NewAccount{UserID: id.MustNew()}); !errors.Is(err, ErrTenantRequired) {
		t.Errorf("Create with zero tenant = %v, want ErrTenantRequired", err)
	}
	if _, err := s.ByProviderUID(context.Background(), q, id.UUID{}, "google", "uid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByProviderUID with zero tenant = %v, want ErrNotFound", err)
	}
	if q.sql != "" {
		t.Errorf("a zero tenant reached the database: %q", q.sql)
	}
}
