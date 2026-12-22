package users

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
	sql  string
	args []any
	row  pgx.Row
}

func (q *recordingQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unexpected Exec")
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

func TestCreateAndByEmailCarryTheTenantExplicitly(t *testing.T) {
	tenantID := id.MustNew()
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}

	_, err := NewStore(nil).Create(context.Background(), q, CreateParams{
		TenantID: tenantID, Email: "a@example.com", PasswordDigest: "digest",
	})
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("Create error = %v, want the row scan to run", err)
	}
	if !strings.Contains(q.sql, "INSERT INTO users (tenant_id, email, password_digest, signup_application_id)") {
		t.Errorf("Create SQL %q does not insert tenant_id", q.sql)
	}
	if len(q.args) != 4 || q.args[0] != tenantID {
		t.Errorf("Create args = %v, want tenant_id %s first", q.args, tenantID)
	}

	q = &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}
	if _, err := NewStore(nil).ByEmail(context.Background(), q, tenantID, "a@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ByEmail = %v, want ErrNotFound", err)
	}
	if !strings.Contains(q.sql, "FROM users WHERE tenant_id = $1 AND email = $2") || len(q.args) != 2 || q.args[0] != tenantID {
		t.Errorf("ByEmail SQL %q args %v do not filter by tenant_id", q.sql, q.args)
	}
}

func TestCreateRefusesAZeroTenantAndByEmailNeverWildcards(t *testing.T) {
	q := &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}
	if _, err := NewStore(nil).Create(context.Background(), q, CreateParams{Email: "a@example.com"}); !errors.Is(err, ErrTenantRequired) {
		t.Errorf("Create with a zero tenant = %v, want ErrTenantRequired", err)
	}
	if q.sql != "" {
		t.Errorf("Create with a zero tenant queried the database: %q", q.sql)
	}
	q = &recordingQuerier{row: stubRow{err: pgx.ErrNoRows}}
	if _, err := NewStore(nil).ByEmail(context.Background(), q, id.UUID{}, "a@example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByEmail with a zero tenant = %v, want ErrNotFound", err)
	}
	if q.sql != "" {
		t.Errorf("ByEmail with a zero tenant queried the database: %q", q.sql)
	}
}
