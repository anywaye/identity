package tenancy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestATemplateCloneCarriesTheBoundaryTheLikeCloneDidNot is the regression
// proof for the template-database fixture. dbtest.Schema used to clone tables
// with LIKE ... INCLUDING ALL into a private schema. LIKE copies columns,
// defaults, checks and indexes; it does NOT copy RLS policies, FORCE RLS,
// triggers, functions or grants. A row-level-security check against that
// clone would therefore pass against tables with no policy at all.
//
// A database clone from the migrated template carries the real catalog. This
// test asserts that on two account-scoped tables, and its negative control
// builds the old LIKE shape and asserts the policy is genuinely absent there
// — without that control the presence assertion would be a tautology.
func TestATemplateCloneCarriesTheBoundaryTheLikeCloneDidNot(t *testing.T) {
	base := dsnOrSkip(t)

	var noise [6]byte
	if _, err := rand.Read(noise[:]); err != nil {
		t.Fatalf("generating a database name: %v", err)
	}
	// The prefix matches bin/provision-testdb's stale sweep, so a killed run
	// cannot leave this database behind for the next one.
	name := "identity_pkg_template_probe_" + hex.EncodeToString(noise[:])

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		t.Fatalf("opening the owner pool: %v", err)
	}
	// Cleanups run LIFO: registering the pool close FIRST means the clone and
	// schema drops registered below run while the pool is still open.
	t.Cleanup(func() { admin.Close() })

	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name+` TEMPLATE identity_template`); err != nil {
		t.Fatalf("cloning identity_template (has bin/provision-testdb run?): %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer dropCancel()
		if _, err := admin.Exec(dropCtx, `DROP DATABASE IF EXISTS `+name); err != nil {
			t.Logf("dropping the probe clone: %v", err)
		}
	})

	appDSN := withAppRole(base, name)
	app, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("opening the app pool on the clone: %v", err)
	}
	t.Cleanup(func() { app.Close() })

	for _, table := range []string{"oidc_clients", "account_users", "api_keys", "account_audit_log"} {
		var rowSecurity, forced bool
		if err := app.QueryRow(ctx, `select relrowsecurity, relforcerowsecurity
			from pg_class where oid = to_regclass('public.' || $1)`, table).Scan(&rowSecurity, &forced); err != nil {
			t.Fatalf("%s: reading the RLS catalog on the clone: %v", table, err)
		}
		if !rowSecurity || !forced {
			t.Errorf("%s: the clone has RLS enabled=%t FORCE=%t, want both true", table, rowSecurity, forced)
		}

		var policies int
		if err := app.QueryRow(ctx, `select count(*) from pg_policies
			where schemaname = 'public' and tablename = $1`, table).Scan(&policies); err != nil {
			t.Fatalf("%s: counting policies on the clone: %v", table, err)
		}
		if policies == 0 {
			t.Errorf("%s: the clone has no RLS policies. A LIKE clone would pass the same check for the wrong reason.", table)
		}

		if !hasPrivilege(ctx, t, app, table) {
			t.Errorf("%s: the app role lost its SELECT grant in the clone", table)
		}
	}

	// NEGATIVE CONTROL: the shape the old fixture built really does lack the
	// policy, so the assertions above can fail and are not comparing a clone
	// with itself.
	schema := "like_probe_" + hex.EncodeToString(noise[:])
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("creating the LIKE probe schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`); err != nil {
			t.Logf("dropping the LIKE probe schema: %v", err)
		}
	})
	if _, err := admin.Exec(ctx, fmt.Sprintf(
		`CREATE TABLE %s.account_users (LIKE public.account_users INCLUDING ALL)`, schema)); err != nil {
		t.Fatalf("building the LIKE probe: %v", err)
	}
	var likePolicies int
	if err := admin.QueryRow(ctx, `select count(*) from pg_policies
		where schemaname = $1 and tablename = 'account_users'`, schema).Scan(&likePolicies); err != nil {
		t.Fatalf("reading the LIKE probe's policies: %v", err)
	}
	if likePolicies != 0 {
		t.Errorf("the LIKE probe has %d policies, so the negative control proves nothing; "+
			"the clone assertion above is no longer known to be able to fail", likePolicies)
	}
}

func hasPrivilege(ctx context.Context, t *testing.T, app *pgxpool.Pool, table string) bool {
	t.Helper()
	var ok bool
	if err := app.QueryRow(ctx, fmt.Sprintf(
		`select has_table_privilege(current_user, 'public.%s', 'SELECT')`, table)).Scan(&ok); err != nil {
		t.Fatalf("%s: reading the app role's grant: %v", table, err)
	}
	return ok
}

// withAppRole points a DSN at the cloned database as the app login role, the
// same credential dbtest.AppDSN derives. It is local to this test so the
// fixture helper stays independent of a *testing.T.
func withAppRole(base, dbname string) string {
	parsed, err := url.Parse(base)
	if err != nil {
		panic("parsing " + dsnVarName + ": " + err.Error())
	}
	user := parsed.User.Username() + "_app"
	password, _ := parsed.User.Password()
	parsed.User = url.UserPassword(user, password)
	parsed.Path = "/" + dbname
	return parsed.String()
}

const dsnVarName = "TEST_DATABASE_URL"
