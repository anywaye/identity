package dbtest

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Pinned gives a test ONE dedicated connection from the package pool for its
// whole lifetime. Unlike a transaction-scoped Schema pool, there is no open
// transaction: each statement autocommits, so owner DDL on the same database
// never blocks behind a test's uncommitted work. An RLS identity can still be
// set for the test because the connection belongs to it alone; Close resets
// both GUCs before returning the connection to the shared pool, so the next
// test cannot inherit a principal.
type pinnedPool struct {
	conn *pgxpool.Conn
}

func (p *pinnedPool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return p.conn.Exec(ctx, sql, args...)
}

func (p *pinnedPool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return p.conn.Query(ctx, sql, args...)
}

func (p *pinnedPool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return p.conn.QueryRow(ctx, sql, args...)
}

func (p *pinnedPool) Begin(ctx context.Context) (pgx.Tx, error) { return p.conn.Begin(ctx) }
func (p *pinnedPool) Ping(ctx context.Context) error            { return p.conn.Ping(ctx) }

func (p *pinnedPool) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = p.conn.Exec(ctx, `select set_config('anywaye.account_id', '', false)`)
	_, _ = p.conn.Exec(ctx, `select set_config('anywaye.user_id', '', false)`)
	p.conn.Release()
}

// Pinned returns an app-role pool on a dedicated connection from the package
// clone, plus the owner pool for setup/DDL assertions. The connection is
// released at test cleanup with its identity GUCs reset.
func Pinned(t *testing.T) (app, owner *pgxpool.Pool) {
	t.Helper()
	return Package(t)
}

// Pin acquires the dedicated connection. Callers register its Close on
// t.Cleanup before doing any work.
func Pin(t *testing.T, app *pgxpool.Pool) DBPool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cloneTimeout)
	defer cancel()
	conn, err := app.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquiring the test's dedicated connection: %v", err)
	}
	p := &pinnedPool{conn: conn}
	t.Cleanup(p.Close)
	return p
}

// isPinned lets BeginAccount/BeginUser pick the appropriate scope: a pinned
// connection is private to one test, so a session setting cannot leak; a
// pooled transaction must use SET LOCAL.
func isPinned(q any) bool {
	_, ok := q.(*pinnedPool)
	return ok
}
