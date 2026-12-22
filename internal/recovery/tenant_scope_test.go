package recovery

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

func TestRecoveryStoreScopesEveryStatementToTheTenant(t *testing.T) {
	tenantID, tokenID, userID := id.MustNew(), id.MustNew(), id.MustNew()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	s := NewStore(nil)
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}

	_, err := s.Create(context.Background(), q, NewToken{
		TenantID: tenantID, UserID: userID, Purpose: PurposePasswordReset, Digest: "digest", CreatedAt: now, ExpiresAt: now,
	})
	if !errors.Is(err, errNoRows) {
		t.Fatalf("Create = %v, want the row scan to run", err)
	}
	if !strings.Contains(q.sql, "INSERT INTO recovery_tokens (tenant_id, user_id") || q.args[0] != tenantID {
		t.Errorf("Create SQL %q args %v do not insert tenant_id", q.sql, q.args)
	}

	if _, err := s.Live(context.Background(), q, tenantID, "digest", PurposePasswordReset, now); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("Live = %v, want ErrTokenNotFound", err)
	}
	if !strings.Contains(q.sql, "WHERE tenant_id = $1 AND token_digest = $2") || q.args[0] != tenantID {
		t.Errorf("Live SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if _, err := s.LiveTarget(context.Background(), q, tenantID, "digest", PurposeEmailChange, now); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("LiveTarget = %v, want ErrTokenNotFound", err)
	}
	if !strings.Contains(q.sql, "WHERE tenant_id = $1 AND target_token_digest = $2") || q.args[0] != tenantID {
		t.Errorf("LiveTarget SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if _, err := s.NewestLive(context.Background(), q, tenantID, userID, PurposePasswordReset, now); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("NewestLive = %v, want ErrTokenNotFound", err)
	}
	if !strings.Contains(q.sql, "WHERE tenant_id = $1 AND user_id = $2") || q.args[0] != tenantID {
		t.Errorf("NewestLive SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if _, err := s.Consume(context.Background(), q, tenantID, tokenID, now); err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if !strings.Contains(q.sql, "WHERE id = $1 AND tenant_id = $2") || q.args[1] != tenantID {
		t.Errorf("Consume SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if _, err := s.ConsumeTarget(context.Background(), q, tenantID, tokenID, now); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("ConsumeTarget = %v, want ErrTokenNotFound", err)
	}
	if !strings.Contains(q.sql, "WHERE id = $1 AND tenant_id = $2") || q.args[1] != tenantID {
		t.Errorf("ConsumeTarget SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}

	if _, err := s.MintTarget(context.Background(), q, tenantID, tokenID, "digest", now); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("MintTarget = %v, want ErrTokenNotFound", err)
	}
	if !strings.Contains(q.sql, "WHERE id = $1 AND tenant_id = $2") || q.args[1] != tenantID {
		t.Errorf("MintTarget SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}
}

func TestRecoveryStoreRefusesAZeroTenant(t *testing.T) {
	s := NewStore(nil)
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}
	now := time.Now().UTC()

	if _, err := s.Create(context.Background(), q, NewToken{UserID: id.MustNew()}); !errors.Is(err, ErrTenantRequired) {
		t.Errorf("Create with zero tenant = %v, want ErrTenantRequired", err)
	}
	if _, err := s.Live(context.Background(), q, id.UUID{}, "digest", PurposePasswordReset, now); !errors.Is(err, ErrTokenNotFound) {
		t.Errorf("Live with zero tenant = %v, want ErrTokenNotFound", err)
	}
	if q.sql != "" {
		t.Errorf("a zero tenant reached the database: %q", q.sql)
	}
}
