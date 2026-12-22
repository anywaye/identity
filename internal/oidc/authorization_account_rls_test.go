package oidc

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

// TestRequireMembershipReadsTheSubjectsMembershipsUnderBeginUser drives the
// real Storage against the real public schema as identity_app, where account_users
// is FORCE-RLS'd with the members policy `user_id = anywaye.current_user_id()`.
// The live 0.1.22 defect was the inverse of what this test asserts: the profile
// read ran on a bare pool with no user context, so an owner's own membership was
// invisible and token exchange answered invalid_grant. begin_user is
// transaction-local, so this can only pass if the read runs inside a transaction
// that sets the subject first.
func TestRequireMembershipReadsTheSubjectsMembershipsUnderBeginUser(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is unset; the OIDC account-binding RLS behaviour was not checked")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// The owner seeds: only it can insert memberships past the account policies.
	owner, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connecting as the owner: %v", err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })

	subject, account, stranger := id.MustNew(), id.MustNew(), id.MustNew()
	seed := func(idToAccount id.UUID, name, slug, role string) {
		t.Helper()
		tx, err := owner.Begin(ctx)
		if err != nil {
			t.Fatalf("beginning the fixture transaction: %v", err)
		}
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`insert into users (tenant_id, id, email, password_digest) values ($1, $2, $3, 'seed')`,
				[]any{tenants.DefaultTenantID(), subject, "oidc-membership-" + subject.String() + "@example.test"}},
			{`select anywaye.begin_account($1)`, []any{idToAccount}},
			{`insert into accounts (id, name, slug) values ($1, $2, $3)`, []any{idToAccount, name, slug}},
			{`insert into account_users (account_id, user_id, role) values ($1, $2, $3)`,
				[]any{idToAccount, subject, role}},
		} {
			if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatalf("seeding the fixture (%s): %v", stmt.sql, err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("committing the fixture: %v", err)
		}
	}

	// Two accounts, only one of which the subject belongs to. A table with one
	// membership would make the positive assertion a tautology.
	seed(account, "Member account", "member-"+account.String()[:8], "owner")
	if _, err := owner.Exec(ctx,
		`insert into accounts (id, name, slug) values ($1, $2, $3)`,
		stranger, "Stranger account", "stranger-"+stranger.String()[:8]); err != nil {
		t.Fatalf("seeding the non-member account: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		for _, accountID := range []id.UUID{account, stranger} {
			if _, err := owner.Exec(bg, `delete from accounts where id = $1`, accountID); err != nil {
				t.Errorf("cleaning up account %s: %v", accountID, err)
			}
		}
		if _, err := owner.Exec(bg, `delete from users where id = $1`, subject); err != nil {
			t.Errorf("cleaning up the fixture user: %v", err)
		}
	})

	// Every connection the store borrows runs as identity_app, the role a
	// deployed identity serves under. SET ROLE is session-level so it survives
	// the transaction TxRunner opens for the membership read.
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parsing the DSN: %v", err)
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `set role identity_app`)
		return err
	}
	app, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("opening the app-role pool: %v", err)
	}
	t.Cleanup(app.Close)

	storage := NewStorage(NewStore(app), NewProfileReader(), nil, nil, clock.System{}, db.Direct{Pool: app}, PathLogin)
	if err := storage.requireMembership(ctx, subject, &account); err != nil {
		t.Fatalf("requireMembership for a member = %v, want nil. On master the "+
			"profile read uses a bare pool: no anywaye.begin_user(subject) means "+
			"the members policy hides the owner's own row and this returns "+
			"ErrAccountNotMember", err)
	}
	if err := storage.requireMembership(ctx, subject, &stranger); !errors.Is(err, ErrAccountNotMember) {
		t.Errorf("requireMembership for a non-member = %v, want ErrAccountNotMember", err)
	}
}
