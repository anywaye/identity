package dbtest

import (
	"context"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RequestPool lets an HTTP test harness give every request its own database
// transaction. Stores and services are built once with the RequestPool, so
// they keep calling the same object; the harness swaps what that object
// delegates to before each request and commits afterwards.
//
// This is the fix for a fixture whose requests shared one long transaction:
// an RLS identity is SET LOCAL, so a principal set for request A leaked into
// request B. Two requests that must see different principals cannot share a
// transaction - each needs its own connection, its own SET LOCAL, and its own
// commit. Data written by request A is committed, which is also what makes a
// multi-request OIDC flow (authorize -> login -> token) work.
type RequestPool struct {
	mu      sync.RWMutex
	base    DBPool
	current DBPool
}

func NewRequestPool(base *pgxpool.Pool) *RequestPool {
	return &RequestPool{base: base}
}

// BasePool is the underlying package pool, for fixture setup that needs a
// dedicated request-scoped transaction outside an HTTP handler.
func (p *RequestPool) BasePool() *pgxpool.Pool { return p.base.(*pgxpool.Pool) }

// Use installs the pool that serves the next request. Passing nil restores
// the base pool, which is useful for fixture setup outside a request.
func (p *RequestPool) Use(q DBPool) {
	p.mu.Lock()
	p.current = q
	p.mu.Unlock()
}

func (p *RequestPool) active() DBPool {
	p.mu.RLock()
	q := p.current
	p.mu.RUnlock()
	if q != nil {
		return q
	}
	return p.base
}

func (p *RequestPool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return p.active().Exec(ctx, sql, args...)
}

func (p *RequestPool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return p.active().Query(ctx, sql, args...)
}

func (p *RequestPool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return p.active().QueryRow(ctx, sql, args...)
}

func (p *RequestPool) Begin(ctx context.Context) (pgx.Tx, error) {
	return p.active().Begin(ctx)
}

func (p *RequestPool) Ping(ctx context.Context) error { return p.active().Ping(ctx) }

func (p *RequestPool) Close() {}

// BeginRequest opens a transaction on a dedicated connection for one HTTP
// request. finish(true) commits so the next request in the same flow can see
// the rows; finish(false) rolls back. The caller must always call finish.
func BeginRequest(base *pgxpool.Pool, budget time.Duration) (DBPool, func(bool)) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	conn, err := base.Acquire(ctx)
	if err != nil {
		panic("dbtest: acquiring a request connection: " + err.Error())
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		conn.Release()
		panic("dbtest: beginning a request transaction: " + err.Error())
	}
	p := &txPool{tx: tx, release: conn.Release}
	var once sync.Once
	return p, func(commit bool) {
		once.Do(func() {
			bg := context.Background()
			if commit {
				_ = tx.Commit(bg)
			} else {
				_ = tx.Rollback(bg)
			}
			p.release()
		})
	}
}
