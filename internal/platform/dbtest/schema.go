package dbtest

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/anywaye/identity/internal/platform/db"
)

// DBPool is what a converted fixture hands out. *pgxpool.Pool satisfies it,
// so a helper taking dbtest.DBPool accepts either a real pool or the
// transaction-scoped one from Schema.
type DBPool interface {
	db.Pool
	Ping(ctx context.Context) error
	Close()
}

// txPool is one connection's transaction presented as a Pool. Every statement
// in a test runs on the same connection, so a service's own TxRunner.Do opens
// a savepoint inside it and the test's rollback erases all of it.
//
// Each statement gets its OWN savepoint at the top of the stack. This is what
// lets a test assert an expected SQL error and carry on: a single long
// transaction would be aborted by that error, and a savepoint anchored at the
// start of the test would erase rows written before it. A per-statement
// savepoint is released on success and rolled back only on that statement's
// error, so nested transaction savepoints underneath it stay intact.
//
// The mutex is load-bearing: pgx.Tx is not safe for concurrent use and this
// repository has race tests that fire 20-50 goroutines at one fixture.
type txPool struct {
	mu      sync.Mutex
	tx      pgx.Tx
	release func()
	once    sync.Once
}

const stmtSavepoint = "dbtest_stmt"

func (p *txPool) run(ctx context.Context, fn func() error) error {
	if _, err := p.tx.Exec(ctx, `SAVEPOINT `+stmtSavepoint); err != nil {
		return err
	}
	err := fn()
	if err != nil {
		_, _ = p.tx.Exec(ctx, `ROLLBACK TO SAVEPOINT `+stmtSavepoint)
	}
	_, _ = p.tx.Exec(ctx, `RELEASE SAVEPOINT `+stmtSavepoint)
	return err
}

func (p *txPool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var tag pgconn.CommandTag
	err := p.run(ctx, func() error {
		var e error
		tag, e = p.tx.Exec(ctx, sql, args...)
		return e
	})
	return tag, err
}

type settlingRow struct {
	pgx.Row
	p   *txPool
	ctx context.Context
}

func (r settlingRow) Scan(dest ...any) error {
	r.p.mu.Lock()
	defer r.p.mu.Unlock()
	// QueryRow has already started the statement; wrap its Scan in a
	// savepoint pair by re-running is impossible, so the row's error path
	// rolls back to the top savepoint armed when the row was created.
	err := r.Row.Scan(dest...)
	if errors.Is(err, pgx.ErrNoRows) {
		// Not a SQL error: the UPDATE ... RETURNING simply matched nothing.
		// The statement's result is still being drained, so issuing a
		// savepoint command here would report "conn busy". Release belongs
		// after the caller has consumed the row.
		return err
	}
	if err != nil {
		_, _ = r.p.tx.Exec(r.ctx, `ROLLBACK TO SAVEPOINT `+stmtSavepoint)
		_, _ = r.p.tx.Exec(r.ctx, `RELEASE SAVEPOINT `+stmtSavepoint)
	} else {
		_, _ = r.p.tx.Exec(r.ctx, `RELEASE SAVEPOINT `+stmtSavepoint)
	}
	return err
}

func (p *txPool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.tx.Exec(ctx, `SAVEPOINT `+stmtSavepoint); err != nil {
		return errorRow{err: err}
	}
	return settlingRow{Row: p.tx.QueryRow(ctx, sql, args...), p: p, ctx: ctx}
}

type errorRow struct{ err error }

func (r errorRow) Scan(...any) error { return r.err }

// bufferedRows materialises a result set so the single connection under a
// test transaction is free for the next statement. pgx holds the connection
// until Rows.Close; RotateRefreshToken issues an UPDATE while a SELECT over
// the same table is still open, which a real pool would answer on a second
// connection. Buffering emulates that without giving up rollback isolation.
type bufferedRows struct {
	fields  []pgconn.FieldDescription
	raw     [][][]byte
	values  [][]any
	tag     pgconn.CommandTag
	err     error
	typeMap *pgtype.Map
	conn    *pgx.Conn
	idx     int
	closed  bool
}

func (r *bufferedRows) Close()                                       { r.closed = true }
func (r *bufferedRows) Err() error                                   { return r.err }
func (r *bufferedRows) CommandTag() pgconn.CommandTag                { return r.tag }
func (r *bufferedRows) FieldDescriptions() []pgconn.FieldDescription { return r.fields }
func (r *bufferedRows) Conn() *pgx.Conn                              { return r.conn }
func (r *bufferedRows) TypeMap() *pgtype.Map                         { return r.typeMap }

func (r *bufferedRows) Next() bool {
	if r.idx >= len(r.raw) {
		r.closed = true
		return false
	}
	r.idx++
	return true
}

func (r *bufferedRows) Scan(dest ...any) error {
	if r.idx == 0 || r.idx > len(r.raw) || r.closed {
		return errors.New("dbtest: Scan before Next or after Close")
	}
	row := r.raw[r.idx-1]
	for i, d := range dest {
		if d == nil || i >= len(row) {
			continue
		}
		if row[i] == nil {
			// pgx leaves the destination untouched for a SQL NULL; most
			// callers pre-initialise their *string / sql.Null* to zero.
			continue
		}
		if err := r.typeMap.Scan(r.fields[i].DataTypeOID, r.fields[i].Format, row[i], d); err != nil {
			return err
		}
	}
	return nil
}

func (r *bufferedRows) Values() ([]any, error) {
	if r.idx == 0 || r.idx > len(r.values) || r.closed {
		return nil, errors.New("dbtest: Values before Next or after Close")
	}
	return r.values[r.idx-1], nil
}

func (r *bufferedRows) RawValues() [][]byte {
	if r.idx == 0 || r.idx > len(r.raw) || r.closed {
		return nil
	}
	return r.raw[r.idx-1]
}

func (p *txPool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var out *bufferedRows
	err := p.run(ctx, func() error {
		rows, err := p.tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		out = &bufferedRows{
			fields:  rows.FieldDescriptions(),
			tag:     rows.CommandTag(),
			typeMap: p.tx.Conn().TypeMap(),
			conn:    p.tx.Conn(),
		}
		for rows.Next() {
			values, err := rows.Values()
			if err != nil {
				return err
			}
			raw := rows.RawValues()
			copied := make([][]byte, len(raw))
			for i, v := range raw {
				copied[i] = append([]byte(nil), v...)
			}
			out.raw = append(out.raw, copied)
			out.values = append(out.values, values)
		}
		out.err = rows.Err()
		out.tag = rows.CommandTag()
		return out.err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (p *txPool) Begin(ctx context.Context) (pgx.Tx, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tx.Begin(ctx)
}

func (p *txPool) Ping(ctx context.Context) error { return p.tx.Conn().Ping(ctx) }

func (p *txPool) Close() {
	p.once.Do(func() {
		_ = p.tx.Rollback(context.Background())
		p.release()
	})
}

// BeginAccountSession is the session-scoped twin for fixtures that use the
// private database clone with real connection pools (SchemaWithOwner). A
// transaction-local setting would vanish at the end of each autocommitted
// statement there; a session setting on that test's dedicated clone lasts for
// the fixture's life. The clone is dropped at test end, so it cannot leak.
func BeginAccountSession(ctx context.Context, q db.Querier, account string) error {
	_, err := q.Exec(ctx, `select set_config('anywaye.account_id', $1, false)`, account)
	return err
}

// BeginUserSession sets the user identity at session scope for fixtures on
// the private clone. account_users' membership policy admits a user reading
// rows about themselves without an account context.
func BeginUserSession(ctx context.Context, q db.Querier, user string) error {
	_, err := q.Exec(ctx, `select set_config('anywaye.user_id', $1, false)`, user)
	return err
}

// BeginAccount sets the account identity on the transaction's connection.
// Business-logic tests that write account-scoped rows directly (rather than
// going through the HTTP middleware, which sets it for them) must call this
// after they know the account id. The GUC is SET LOCAL, so it dies with the
// per-test rollback.
func BeginAccount(ctx context.Context, q db.Querier, account string) error {
	_, err := q.Exec(ctx, `select anywaye.begin_account($1::uuid)`, account)
	return err
}

// BeginUser sets the user identity the membership policies read.
func BeginUser(ctx context.Context, q db.Querier, user string) error {
	_, err := q.Exec(ctx, `select anywaye.begin_user($1::uuid)`, user)
	return err
}

// Schema returns a transaction-scoped Pool on this package's cloned database.
// No DDL, no GRANT and no DROP SCHEMA per test: the once-cloned package DB
// carries the migrated catalog, and the rollback erases the test's rows.
func Schema(t *testing.T) DBPool {
	t.Helper()

	app, _ := Package(t)
	ctx, cancel := context.WithTimeout(context.Background(), cloneTimeout)
	defer cancel()

	conn, err := app.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquiring a connection from the package pool: %v", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		conn.Release()
		t.Fatalf("beginning the per-test transaction: %v", err)
	}
	p := &txPool{tx: tx, release: conn.Release}
	t.Cleanup(p.Close)
	return p
}
