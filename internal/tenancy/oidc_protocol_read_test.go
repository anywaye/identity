package tenancy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The protocol policy is deliberately NAMED so a test can find it in the catalog.
// A policy whose name nobody knows is a policy nobody can prove is select-only.
const protocolSelectPolicy = "oidc_clients_anywaye_protocol_select"

// TestTenancyOIDCProtocolReadsWorkWithoutAnAccountContext is the regression for
// the live finding: 00016's FORCE RLS on oidc_clients confines every read to
// `account_id = current_account_id()`, but discovery, authorize, token and CORS
// run with NO account in the session, so `current_account_id()` is NULL and the
// comparison is NULL for every row. Registration (account set) succeeded and the
// next protocol request could not see the client it had just registered.
//
// Everything happens in one transaction that is rolled back: no public-schema
// mutation survives the test. The owner seeds and inspects the catalog, then the
// connection switches to identity_app — the same NOSUPERUSER NOBYPASSRLS role
// production serves under — for every behavioural assertion.
func TestTenancyOIDCProtocolReadsWorkWithoutAnAccountContext(t *testing.T) {
	dsn := dsnOrSkip(t)

	ctx, cancel := context.WithTimeout(context.Background(), dbProofBudget)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connecting as the owner: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })

	if _, err := conn.Exec(ctx, `begin`); err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(context.Background(), `rollback`); err != nil {
			t.Logf("rollback: %v", err)
		}
	})

	t.Run("the protocol policy is select-only and leaves the four scoped policies intact", func(t *testing.T) {
		var enabled, forced bool
		if err := conn.QueryRow(ctx,
			`select relrowsecurity, relforcerowsecurity from pg_class where oid = 'oidc_clients'::regclass`,
		).Scan(&enabled, &forced); err != nil {
			t.Fatalf("reading oidc_clients' RLS flags: %v", err)
		}
		if !enabled || !forced {
			t.Fatalf("oidc_clients has enabled=%v forced=%v: the policy this test is about is not "+
				"even evaluated (or the owner is exempt from it), so the assertions below prove nothing", enabled, forced)
		}

		rows, err := conn.Query(ctx, `
			select polname, polcmd, polpermissive, polroles::regrole[]::text,
			       coalesce(pg_get_expr(polqual, polrelid), ''),
			       coalesce(pg_get_expr(polwithcheck, polrelid), '')
			  from pg_policy
			 where polrelid = 'oidc_clients'::regclass`)
		if err != nil {
			t.Fatalf("reading the oidc_clients policies: %v", err)
		}
		defer rows.Close()

		policies := map[string]protocolPolicy{}
		for rows.Next() {
			var p protocolPolicy
			if err := rows.Scan(&p.name, &p.cmd, &p.permissive, &p.roles, &p.qual, &p.withCheck); err != nil {
				t.Fatalf("scanning a policy: %v", err)
			}
			policies[p.name] = p
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("iterating the policies: %v", err)
		}
		if len(policies) != 5 {
			t.Fatalf("oidc_clients has %d policies (%v), want the original four plus the "+
				"protocol select: a policy dropped here would make the behavioural arms green for "+
				"the wrong reason", len(policies), policyNames(policies))
		}

		p, ok := policies[protocolSelectPolicy]
		if !ok {
			t.Fatalf("no %s policy on oidc_clients; found %v. That is the live defect: the table "+
				"has no policy for an account-less protocol read.", protocolSelectPolicy, policyNames(policies))
		}
		if p.cmd != "r" {
			t.Errorf("the protocol policy has cmd %q, want 'r' (SELECT). A shared SELECT/UPDATE/DELETE "+
				"policy would open a write path with no account context", p.cmd)
		}
		if !p.permissive {
			t.Error("the protocol policy is restrictive: it would AND with the account-scoped SELECT " +
				"policy and still hide every row from an account-less request")
		}
		// The policy names its roles at RUNTIME as current_user and
		// current_user || '_app' — identity/identity_app on a provisioned local
		// cluster, identity_app/identity_app_app on kit's prod cluster. Derive
		// both from the connection's current_user so this holds under either
		// naming; a hardcoded pair would fail on prod for the same reason the
		// original migration did.
		var migrationRole string
		if err := conn.QueryRow(ctx, `select current_user`).Scan(&migrationRole); err != nil {
			t.Fatalf("reading current_user: %v", err)
		}
		for _, role := range []string{migrationRole, migrationRole + "_app"} {
			if !strings.Contains(p.roles, role) {
				t.Errorf("the protocol policy's roles are %s, which does not name %s (derived "+
					"from current_user %s). Both the migration role and its companion login "+
					"role must be covered", p.roles, role, migrationRole)
			}
		}
		if p.withCheck != "" {
			t.Errorf("the protocol policy has WITH CHECK %q: it must grant no write of any kind", p.withCheck)
		}
		qual := strings.ToLower(p.qual)
		for _, want := range []string{"anywaye.current_account_id()", "is null", "account_id"} {
			if !strings.Contains(qual, want) {
				t.Errorf("the protocol policy's USING (%s) does not contain %q. It must open reads only "+
					"when there is no account context, and scope by account_id when there is one", p.qual, want)
			}
		}

		for name, cmd := range map[string]string{
			"oidc_clients_anywaye_select": "r", "oidc_clients_anywaye_insert": "a",
			"oidc_clients_anywaye_update": "w", "oidc_clients_anywaye_delete": "d",
		} {
			base, ok := policies[name]
			if !ok {
				t.Errorf("the original policy %s is gone; found %v", name, policyNames(policies))
				continue
			}
			if base.cmd != cmd {
				t.Errorf("the original policy %s has cmd %q, want %q", name, base.cmd, cmd)
			}
			written := strings.ToLower(base.qual + " " + base.withCheck)
			if strings.Contains(written, "is null") || strings.Contains(written, "true") {
				t.Errorf("the original policy %s was widened to %q / %q. Writes and account-context "+
					"reads must stay scoped to the account", name, base.qual, base.withCheck)
			}
			if !strings.Contains(written, "account_id") || !strings.Contains(written, "anywaye.current_account_id()") {
				t.Errorf("the original policy %s (%q / %q) no longer scopes by account_id",
					name, base.qual, base.withCheck)
			}
		}
	})

	tenantA, tenantB, clientA, clientB := seedProtocolClients(ctx, t, conn)

	if _, err := conn.Exec(ctx, `set local role identity_app`); err != nil {
		t.Fatalf("assuming the app role: %v", err)
	}

	t.Run("a request with no account can resolve a registered client and its origins", func(t *testing.T) {
		if _, err := conn.Exec(ctx, `select anywaye.begin_account(null)`); err != nil {
			t.Fatalf("clearing the account identity: %v", err)
		}
		got := countProtocolClients(ctx, t, conn, `client_id = any($1::text[])`, []string{clientA, clientB})
		if got != 2 {
			t.Fatalf("as identity_app with NO account, the authorize lookup saw %d of the two "+
				"registered clients, want 2. On master this is 0: current_account_id() is NULL, so "+
				"account_id = NULL hides every row and /oidc/authorize answers 400 "+
				"'unable to retrieve client by id'", got)
		}

		// The exact query Store.ActiveOrigins issues, not a paraphrase of it.
		rows, err := conn.Query(ctx, `select distinct unnest(allowed_origins) from oidc_clients where revoked_at is null`)
		if err != nil {
			t.Fatalf("reading active origins: %v", err)
		}
		defer rows.Close()
		var origins []string
		for rows.Next() {
			var origin string
			if err := rows.Scan(&origin); err != nil {
				t.Fatalf("scanning an origin: %v", err)
			}
			origins = append(origins, origin)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("iterating origins: %v", err)
		}
		for _, origin := range []string{"https://protocol-a.example", "https://protocol-b.example"} {
			if !strings.Contains(strings.Join(origins, ","), origin) {
				t.Errorf("the CORS allow-list is %v, which does not contain %s. A registered origin "+
					"must earn an ACAO header on the first protocol request after registration", origins, origin)
			}
		}
	})

	for _, tc := range []struct {
		name, account, own, other string
	}{
		{"account A still sees only A", tenantA, clientA, clientB},
		{"account B still sees only B", tenantB, clientB, clientA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := conn.Exec(ctx, `select anywaye.begin_account($1)`, tc.account); err != nil {
				t.Fatalf("setting the account identity: %v", err)
			}
			if got := countProtocolClients(ctx, t, conn, `client_id = $1`, tc.own); got != 1 {
				t.Errorf("with its own account set, the lookup saw %d of its own client, want 1", got)
			}
			if got := countProtocolClients(ctx, t, conn, `client_id = $1`, tc.other); got != 0 {
				t.Errorf("with its own account set, the lookup saw %d of ANOTHER tenant's client, "+
					"want 0. The protocol policy must not be USING(true) for an authenticated session", got)
			}
			if got := countProtocolClients(ctx, t, conn, `true`); got != 1 {
				t.Errorf("an unqualified read saw %d rows, want exactly its own 1", got)
			}
		})
	}

	t.Run("writes stay account-scoped", func(t *testing.T) {
		if _, err := conn.Exec(ctx, `select anywaye.begin_account($1)`, tenantA); err != nil {
			t.Fatalf("setting the account identity: %v", err)
		}
		tag, err := conn.Exec(ctx,
			`update oidc_clients set name = 'stolen' where account_id = $1`, tenantB)
		if err != nil {
			t.Fatalf("the cross-account UPDATE: %v", err)
		}
		if tag.RowsAffected() != 0 {
			t.Errorf("a cross-account UPDATE matched %d rows, want 0", tag.RowsAffected())
		}
		tag, err = conn.Exec(ctx, `delete from oidc_clients where account_id = $1`, tenantB)
		if err != nil {
			t.Fatalf("the cross-account DELETE: %v", err)
		}
		if tag.RowsAffected() != 0 {
			t.Errorf("a cross-account DELETE matched %d rows, want 0", tag.RowsAffected())
		}
		if _, err := conn.Exec(ctx, `savepoint protocol_insert`); err != nil {
			t.Fatalf("opening a savepoint for the refused INSERT: %v", err)
		}
		_, err = conn.Exec(ctx, `
			insert into oidc_clients
				(account_id, client_id, name, secret_digest, redirect_uris, grant_types, scopes)
			values ($1, $2, 'intruder', repeat('a', 64), array['http://x/cb'], array['authorization_code'], array['openid'])`,
			tenantB, "protocol-intruder-000000000000")
		if state := sqlStateOf(err); state != "42501" {
			t.Errorf("an INSERT into another account returned SQLSTATE %q, want 42501: WITH CHECK on "+
				"writes must remain account-scoped (err: %v)", state, err)
		}
		if _, err := conn.Exec(ctx, `rollback to savepoint protocol_insert`); err != nil {
			t.Fatalf("rolling back the refused INSERT: %v", err)
		}
		if _, err := conn.Exec(ctx, `release savepoint protocol_insert`); err != nil {
			t.Fatalf("releasing the savepoint: %v", err)
		}

		if _, err := conn.Exec(ctx, `select anywaye.begin_account($1)`, tenantB); err != nil {
			t.Fatalf("setting B's identity to read its row back: %v", err)
		}
		if got := countProtocolClients(ctx, t, conn, `client_id = $1`, clientB); got != 1 {
			t.Errorf("B's client is no longer intact after the refused writes (%d rows, want 1)", got)
		}
		if _, err := conn.Exec(ctx, `select anywaye.begin_account($1)`, tenantA); err != nil {
			t.Fatalf("setting A's identity to read its row back: %v", err)
		}
		if got := countProtocolClients(ctx, t, conn, `client_id = $1 and name = 'A'`, clientA); got != 1 {
			t.Errorf("A's client was changed by the cross-account UPDATE (%d unchanged rows, want 1)", got)
		}
	})
}

// seedProtocolClients writes two registrations as the owner, each under its own
// account identity — the same way registration reaches the table in production.
// The caller's transaction is rolled back, so neither account nor client outlives
// the test.
func seedProtocolClients(ctx context.Context, t *testing.T, conn *pgx.Conn) (tenantA, tenantB, clientA, clientB string) {
	t.Helper()

	out := make([]string, 0, 4)
	for _, label := range []string{"a", "b"} {
		var tenant string
		if err := conn.QueryRow(ctx, `select gen_random_uuid()::text`).Scan(&tenant); err != nil {
			t.Fatalf("minting a tenant id: %v", err)
		}
		clientID := "protocol-" + label + "-" + strings.ReplaceAll(tenant, "-", "")
		origin := "https://protocol-" + label + ".example"

		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`select anywaye.begin_account($1)`, []any{tenant}},
			{`insert into accounts (id, name, slug, personal) values ($1, $2, $3, false)`,
				[]any{tenant, "Protocol " + strings.ToUpper(label), "protocol-" + label + "-" + tenant[:8]}},
			{`insert into oidc_clients
				(account_id, client_id, name, secret_digest, redirect_uris, grant_types, scopes, allowed_origins)
				values ($1, $2, $3, $4, array['http://127.0.0.1:3000/cb'],
				        array['authorization_code'], array['openid'], array[$5])`,
				[]any{tenant, clientID, strings.ToUpper(label), strings.Repeat("a", 64), origin}},
		} {
			if _, err := conn.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				t.Fatalf("seeding tenant %s: %v\n%s", label, err, stmt.sql)
			}
		}
		out = append(out, tenant, clientID)
	}
	if _, err := conn.Exec(ctx, `select anywaye.begin_account(null)`); err != nil {
		t.Fatalf("clearing the seeding identity: %v", err)
	}
	return out[0], out[2], out[1], out[3]
}

type protocolPolicy struct {
	name, cmd, roles, qual, withCheck string
	permissive                        bool
}

func policyNames(policies map[string]protocolPolicy) []string {
	out := make([]string, 0, len(policies))
	for name := range policies {
		out = append(out, name)
	}
	return out
}

func countProtocolClients(ctx context.Context, t *testing.T, conn *pgx.Conn, where string, args ...any) int {
	t.Helper()
	var n int
	if err := conn.QueryRow(ctx, `select count(*) from oidc_clients where `+where, args...).Scan(&n); err != nil {
		t.Fatalf("counting oidc_clients with %q: %v", where, err)
	}
	return n
}

func sqlStateOf(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return "<not a PostgreSQL error>"
}
