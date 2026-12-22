package oidc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/platform/dbtest"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

// TestTheAppRoleCanWriteTheProtocolLedger is the regression proof for
// migrations/00044. 00035 created oidc_refresh_tokens without granting the app
// login any privilege on it, so the service's own app-role pool could neither
// mint nor rotate a refresh token; the old LIKE-clone fixture hid that by
// granting DML on its private tables. The same gap existed on applications.
//
// The assertion is at the grant layer: first the catalog privilege, then one
// real INSERT/SELECT/UPDATE through the app role inside a rolled-back
// transaction. DELETE is required on refresh tokens by the family sweep and
// on applications by applications.Store.Delete.
func TestTheAppRoleCanWriteTheProtocolLedger(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pool, owner := dbtest.Package(t)
	for _, table := range []string{"oidc_refresh_tokens", "applications"} {
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
			var ok bool
			if err := pool.QueryRow(ctx, `select has_table_privilege(current_user, $1, $2)`,
				"public."+table, priv).Scan(&ok); err != nil {
				t.Fatalf("%s: reading %s privilege: %v", table, priv, err)
			}
			if !ok {
				t.Errorf("%s: identity_app lacks %s; migrations/00044 must grant it", table, priv)
			}
		}
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	digest := dbtest.UniqueEmail(t)
	if _, err := tx.Exec(ctx, `insert into applications (tenant_id, key, name, kind, domain) values ($1, $2, $3, $4, $5)`,
		tenants.DefaultTenantID(), "grant-probe-"+dbtest.UniqueEmail(t)[:8], "Grant probe", "web", "example.test"); err != nil {
		t.Fatalf("app role inserting an application: %v", err)
	}

	// refresh tokens have an FK to a live oidc_client, so build that parent
	// through the owner credential (the registration path) before the app
	// role writes the ledger row.
	otx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatalf("beginning owner setup: %v", err)
	}
	userID, accountID, clientID := id.MustNew(), id.MustNew(), id.MustNew()
	for _, stmt := range []string{
		`insert into users (tenant_id, id, email, password_digest) values ($1, $2, $3, 'digest')`,
	} {
		if _, err := otx.Exec(ctx, stmt, tenants.DefaultTenantID(), userID, dbtest.UniqueEmail(t)); err != nil {
			t.Fatalf("owner inserting a user: %v", err)
		}
	}
	if _, err := otx.Exec(ctx, `insert into accounts (id, name, slug) values ($1, $2, $3)`,
		accountID, "Grant probe", "grant-probe-"+clientID.String()[:8]); err != nil {
		t.Fatalf("owner inserting an account: %v", err)
	}
	if _, err := otx.Exec(ctx, `select anywaye.begin_account($1)`, accountID); err != nil {
		t.Fatalf("setting the account identity: %v", err)
	}
	if _, err := otx.Exec(ctx, `insert into oidc_clients
		(id, client_id, account_id, name, secret_digest, redirect_uris, grant_types, scopes, created_at)
		values ($1, $2, $3, $4, $5, $6, $7, $8, now())`,
		clientID, dbtest.UniqueEmail(t), accountID, "Grant probe",
		strings.Repeat("a", 64), []string{"https://example.test/cb"},
		[]string{"authorization_code"}, []string{"openid"}); err != nil {
		t.Fatalf("owner inserting a client: %v", err)
	}
	if err := otx.Commit(ctx); err != nil {
		t.Fatalf("committing owner setup: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = owner.Exec(bg, `delete from users where id = $1`, userID)
		_, _ = owner.Exec(bg, `delete from accounts where id = $1`, accountID)
	})
	if _, err := tx.Exec(ctx, `insert into oidc_refresh_tokens
		(id, client_row_id, subject, token_digest, scopes, issued_at, expires_at)
		values ($1, $2, $3, $4, $5, now(), now() + interval '1 hour')`,
		id.MustNew(), clientID, userID, digest, []string{"openid"}); err != nil {
		t.Fatalf("app role inserting a refresh token: %v", err)
	}
	var n int
	if err := tx.QueryRow(ctx, `select count(*) from oidc_refresh_tokens where token_digest = $1`, digest).Scan(&n); err != nil {
		t.Fatalf("app role reading refresh tokens: %v", err)
	}
	if n != 1 {
		t.Errorf("app role read %d refresh rows, want 1", n)
	}
	tag, err := tx.Exec(ctx, `update oidc_refresh_tokens set scopes = $1 where token_digest = $2`,
		[]string{"openid", "email"}, digest)
	if err != nil {
		t.Fatalf("app role updating a refresh token: %v", err)
	}
	if tag.RowsAffected() != 1 {
		t.Errorf("app role updated %d rows, want 1", tag.RowsAffected())
	}
}
