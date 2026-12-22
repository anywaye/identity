package sessions

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

type recordingQuerier struct {
	sql  string
	args []any
	row  pgx.Row
}

func (q *recordingQuerier) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	q.sql, q.args = sql, args
	return pgconn.CommandTag{}, nil
}
func (q *recordingQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected Query")
}
func (q *recordingQuerier) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q.sql, q.args = sql, args
	return q.row
}

var _ db.Querier = (*recordingQuerier)(nil)

type stubRow struct{ err error }

func (r stubRow) Scan(...any) error { return r.err }

func TestSessionsStoreScopesEveryStatementToTheTenant(t *testing.T) {
	tenantID, sessionID, userID := id.MustNew(), id.MustNew(), id.MustNew()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	s := NewStore(nil)
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}

	if _, err := s.Create(context.Background(), q, NewSession{
		TenantID: tenantID, UserID: userID, TokenDigest: "digest", ExpiresAt: now,
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("Create = %v, want the row scan to run", err)
	}
	if !strings.Contains(q.sql, "INSERT INTO sessions (tenant_id, user_id, token_digest") || q.args[0] != tenantID {
		t.Errorf("Create SQL %q args %v do not insert tenant_id", q.sql, q.args)
	}

	if _, err := s.ByToken(context.Background(), q, tenantID, "token", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ByToken = %v, want ErrNotFound", err)
	}
	if !strings.Contains(q.sql, "WHERE token_digest = $1 AND expires_at > $2 AND tenant_id = $3") ||
		len(q.args) != 3 || q.args[2] != tenantID {
		t.Errorf("ByToken SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if err := s.Revoke(context.Background(), q, tenantID, sessionID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !strings.Contains(q.sql, "DELETE FROM sessions WHERE id = $1 AND tenant_id = $2") || q.args[1] != tenantID {
		t.Errorf("Revoke SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if err := s.RevokeAllForUser(context.Background(), q, tenantID, userID); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	if !strings.Contains(q.sql, "DELETE FROM sessions WHERE user_id = $1 AND tenant_id = $2") || q.args[1] != tenantID {
		t.Errorf("RevokeAllForUser SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if _, err := s.RevokeOneForUser(context.Background(), q, tenantID, userID, sessionID); err != nil {
		t.Fatalf("RevokeOneForUser: %v", err)
	}
	if !strings.Contains(q.sql, "DELETE FROM sessions WHERE id = $1 AND user_id = $2 AND tenant_id = $3") || q.args[2] != tenantID {
		t.Errorf("RevokeOneForUser SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}
}

func TestSessionsStoreRefusesAZeroTenant(t *testing.T) {
	s := NewStore(nil)
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}
	now := time.Now().UTC()

	if _, err := s.Create(context.Background(), q, NewSession{UserID: id.MustNew()}); !errors.Is(err, ErrTenantRequired) {
		t.Errorf("Create with zero tenant = %v, want ErrTenantRequired", err)
	}
	if _, err := s.ByToken(context.Background(), q, id.UUID{}, "token", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByToken with zero tenant = %v, want ErrNotFound", err)
	}
	if q.sql != "" {
		t.Errorf("a zero tenant reached the database: %q", q.sql)
	}
}
