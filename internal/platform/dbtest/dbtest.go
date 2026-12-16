package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anywaye/identity/internal/platform/db"
)

// EnvVar names the environment variable that points at a throwaway database.
//
// IT IS THE OWNER, and that is a decision with two credentials behind it rather
// than one. `docker-compose.yml` logs the running service in as `identity_app`;
// the role here is the OWNER, because a test has to do two things at once and no
// single role can do both. It applies migrations, creates the private schemas in
// Schema, truncates in Reset, and seeds fixture rows the application is then
// supposed to be unable to see — none of which the application role may do at
// all. Meanwhile the pool UNDER TEST is the app role, so a query in a test is
// answered under the same policies and the same grants production answers it
// under. One DSN, two roles, and the split is the only arrangement in which both
// claims are true at once.
const EnvVar = "TEST_DATABASE_URL"

const appRoleSuffix = "_app"

// AppDSN returns EnvVar with the user replaced by the app login role, and is the
// DSN every pool under test is opened with.
//
// IT IS DERIVED, NOT CONFIGURED, and the reason is appRoleSuffix's. The password
// is left alone: every role in a development cluster takes the cluster password by
// design (kit's `10-cluster.sh`), and CI's job creates `identity_app` with the same
// literal it creates the owner with, so this is a real login with real
// authentication — not a `SET ROLE`, which would succeed against a role that
// cannot log in at all and so would prove nothing about the one that can.
func AppDSN(t *testing.T) string {
	t.Helper()

	owner := dsn(t)
	parsed, err := url.Parse(owner)
	if err != nil {
		panic("dbtest: parsing " + EnvVar + ": " + err.Error())
	}

	login := parsed.User.Username() + appRoleSuffix
	if login == appRoleSuffix {
		t.Fatalf("%s carries no user name, so the app role derived from it is %q. "+
			"%s is the OWNER credential: it has to name a role, and the pool under "+
			"test connects as that role plus %q.", EnvVar, login, EnvVar, appRoleSuffix)
	}
	password, _ := parsed.User.Password()
	parsed.User = url.UserPassword(login, password)

	return parsed.String()
}

// Pool returns a pool connected as the app login role, skipping the test when
// EnvVar is unset. The schema must already be applied — migrations are a deploy
// step, not a test step — so run `goose -dir migrations postgres "$DATABASE_URL"
// up` first, as migrations/README.md describes.
//
// NOT the owner, and assertAppRole below is what stops that from being a claim.
// Postgres exempts a table's owner from its own row-level-security policies, so
// every account boundary in migrations/00016 was inert for a pool that ran as it:
// `select count(*) from account_users` would have answered with the whole table
// and the assertion beside it would have passed for the wrong reason.
func Pool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dsn := AppDSN(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.Open(ctx, dsn, db.DefaultOptions())
	if err != nil {
		t.Fatalf("opening a pool against %s as the app role: %v", EnvVar, err)
	}
	t.Cleanup(pool.Close)

	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("%s is set but not reachable (%v). Is the server up, and are the "+
			"migrations applied? `goose -dir migrations postgres \"$DATABASE_URL\" up`", EnvVar, err)
	}

	assertAppRole(t, pool)

	return pool
}

func assertAppRole(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var who string
	if err := pool.QueryRow(ctx, `select current_user`).Scan(&who); err != nil {
		t.Fatalf("reading current_user from the pool under test: %v", err)
	}
	if !strings.HasSuffix(who, appRoleSuffix) {
		t.Fatalf("the pool under test is logged in as %q, which is not an app login role. "+
			"A pool on the owner bypasses every row-level-security policy in "+
			"migrations/00016, so this run did not test the account boundary.", who)
	}
}

// OwnerPool returns a pool on EnvVar — the OWNER — skipping the test when the
// variable is unset.
//
// FOR SETUP THAT IS NOT DML, and only for that. DDL, TRUNCATE and the private
// schemas of Schema are ownership privileges, `identity_app` cannot hold any of
// them, and migrations/00019 grants it DML and nothing else on purpose: a role
// that can drop a table can drop the row-level-security policies on it, which is
// the one privilege this architecture exists to withhold.
//
// The distinction to keep is WHERE the privilege is used, not who holds it. Setup
// through here, assertions through Pool. A test that asserted through an owner
// pool would report the account boundary proven while running as the one role the
// boundary exempts.
func OwnerPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.Open(ctx, dsn(t), db.DefaultOptions())
	if err != nil {
		t.Fatalf("opening an owner pool against %s: %v", EnvVar, err)
	}
	t.Cleanup(pool.Close)

	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("%s is set but not reachable as the owner (%v).", EnvVar, err)
	}

	return pool
}

// UniqueEmail returns an address no other test, in any package, in any run, will
// use.
//
// It is built from the test's name so a failing test is greppable in the table,
// plus random bytes so a second run against the same database does not collide
// with the first. The result satisfies users.ValidateEmail — including the RFC
// 5321 limit of 64 characters on the local part, which a long test name will
// otherwise blow through.
func UniqueEmail(t *testing.T) string {
	t.Helper()

	var noise [6]byte
	if _, err := rand.Read(noise[:]); err != nil {
		t.Fatalf("generating a unique test email: %v", err)
	}

	label := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return '-'
		}
	}, t.Name())
	label = strings.Trim(label, "-")

	if len(label) > 64-12-1 {
		label = label[:64-12-1]
		label = strings.TrimRight(label, "-")
	}

	return fmt.Sprintf("%s-%s@example.com", label, hex.EncodeToString(noise[:]))
}

// Reset truncates every table this service owns.
//
// It is deliberately not used by ordinary tests — see the package comment. Call
// it from a single test, or run it by hand, when you want to inspect the
// database or reproduce a failure from an empty state. Calling it from two tests
// at once, or from a test running beside another package's tests, will delete
// their rows.
//
// IT OPENS ITS OWN POOL ON EnvVar, and the argument it used to take is gone.
// TRUNCATE is an OWNER privilege: it is not in the grant set migrations/00019
// gives the app role and could not be, because a role that can truncate its own
// tables can empty an account boundary from underneath it. A pool handed in by a
// caller is the app role by construction — see Pool — so passing one would have
// been a way to call this with a credential guaranteed to fail. There were no
// callers when it changed, which is the only reason a signature change was
// available at all rather than a second function with a misleading name.
func Reset(t *testing.T) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := db.Open(ctx, dsn(t), db.DefaultOptions())
	if err != nil {
		t.Fatalf("opening an owner pool against %s: %v", EnvVar, err)
	}
	defer pool.Close()

	if _, err := pool.Exec(ctx, `TRUNCATE TABLE user_audit_log, account_audit_log, api_keys, mfa_challenges, mfa_used_totp_steps, mfa_recovery_codes, mfa_credentials, oidc_access_tokens, oidc_auth_requests, oidc_clients, outbox_events, connected_accounts, sessions, account_invitations, account_users, accounts, users CASCADE`); err != nil {
		t.Fatalf("truncating: %v", err)
	}
}

// SchemaWithOwner is Schema plus a second pool on the SAME private schema, logged
// in as the owner.
//
// It exists for the handful of assertions that cannot be made as the application
// role, because the thing they do is DDL: `ALTER TABLE … ADD CONSTRAINT`,
// `ALTER TABLE … DISABLE TRIGGER`, `CREATE INDEX`. Those are ownership
// privileges, migrations/00019 cannot grant them to `identity_app` and should
// not, and a test that reaches for one now fails with `must be owner of table …`.
// That failure is correct — the fix is not a grant, it is a second credential in
// the test — and this is where the second credential is.
//
// THE OWNER POOL IS FOR SETUP, NOT FOR THE ASSERTION. A test that seeded its
// fixture and then asserted through the owner would prove nothing about the
// boundary, which is the entire reason Pool is the app role at all. The split is
// the same one production makes: the owner migrates, the app role serves.
// SchemaWithOwner is the companion fixture for the handful of tests that
// need TWO connections to see the same committed rows - the owner does DDL or
// trigger surgery on one while the app asserts through another. A single
// rolled-back transaction cannot give that, so these tests get a private
// DATABASE cloned from the migrated template. The clone is one CREATE
// DATABASE statement, not the old 63-DDL LIKE schema: policies, FORCE RLS,
// triggers, functions, enum types, constraints, indexes and grants are all
// carried by the template and verified by template_clone_test.go.
func SchemaWithOwner(t *testing.T) (app, owner *pgxpool.Pool) {
	t.Helper()

	base := dsn(t)
	var noise [6]byte
	if _, err := rand.Read(noise[:]); err != nil {
		t.Fatalf("generating a clone name: %v", err)
	}
	name := ownerFromDSN(base) + packageMarker + "owner_" + hex.EncodeToString(noise[:])

	ctx, cancel := context.WithTimeout(context.Background(), cloneTimeout)
	defer cancel()

	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		t.Fatalf("opening the owner connection: %v", err)
	}
	t.Cleanup(func() { admin.Close() })

	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name+` TEMPLATE `+ownerFromDSN(base)+templateSuffix+
		` OWNER `+ownerFromDSN(base)); err != nil {
		t.Fatalf("cloning the template for this test: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer dropCancel()
		if _, err := admin.Exec(dropCtx, `DROP DATABASE IF EXISTS `+name); err != nil {
			t.Logf("dropping the test clone %s: %v", name, err)
		}
	})

	appDSN, err := withDatabase(base, name, appRoleSuffix)
	if err != nil {
		t.Fatalf("building the app DSN: %v", err)
	}
	ownerDSN, err := withDatabase(base, name, "")
	if err != nil {
		t.Fatalf("building the owner DSN: %v", err)
	}
	opts := db.Options{MaxConns: 4, MinConns: 0, MaxConnIdleTime: time.Minute, MaxConnLifetime: time.Hour, ConnectTimeout: 10 * time.Second}
	appPool, err := db.Open(ctx, appDSN, opts)
	if err != nil {
		t.Fatalf("opening the app pool on the test clone: %v", err)
	}
	ownerPool, err := db.Open(ctx, ownerDSN, opts)
	if err != nil {
		appPool.Close()
		t.Fatalf("opening the owner pool on the test clone: %v", err)
	}
	t.Cleanup(func() { appPool.Close(); ownerPool.Close() })

	assertAppRole(t, appPool)
	return appPool, ownerPool
}

func appRoleName(t *testing.T) string {
	t.Helper()

	parsed, err := url.Parse(AppDSN(t))
	if err != nil {
		panic("dbtest: parsing the app DSN: " + err.Error())
	}
	return parsed.User.Username()
}

func dsn(t *testing.T) string {
	t.Helper()

	value := os.Getenv(EnvVar)
	if value == "" {
		t.Skipf("%s is not set; skipping the integration test", EnvVar)
	}
	return value
}
