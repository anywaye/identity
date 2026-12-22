package oidc

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/tenants"
)

// TestOIDCProtocolPathsResolveAClientWithNoAccountContext drives the real
// Storage and Store methods against the real public schema as identity_app, not
// a schema clone: dbtest's `LIKE INCLUDING ALL` copies columns and indexes but
// not RLS policies, which is why the live defect was invisible to every unit
// test. The transaction is rolled back, so no row outlives the test.
func TestOIDCProtocolPathsResolveAClientWithNoAccountContext(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is unset; the OIDC protocol RLS behaviour was not checked")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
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

	var account, stranger string
	if err := conn.QueryRow(ctx, `select gen_random_uuid()::text, gen_random_uuid()::text`).
		Scan(&account, &stranger); err != nil {
		t.Fatalf("minting tenant ids: %v", err)
	}
	clientID := "protocol-path-" + strings.ReplaceAll(account, "-", "")
	origin := "https://rls-protocol.example"

	var createdBy string
	if err := conn.QueryRow(ctx, `insert into users (tenant_id, email, password_digest)
		values ($1, $2, 'not-a-real-digest') returning id::text`,
		tenants.DefaultTenantID(), "oidc-rls-"+strings.ReplaceAll(account, "-", "")+"@example.test").Scan(&createdBy); err != nil {
		t.Fatalf("seeding the registering user: %v", err)
	}

	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`select anywaye.begin_account($1)`, []any{account}},
		{`insert into accounts (id, name, slug, personal) values ($1, $2, $3, false)`,
			[]any{account, "Protocol path", "protocol-path-" + account[:8]}},
		{`insert into oidc_clients
			(account_id, client_id, name, secret_digest, redirect_uris, grant_types, scopes, allowed_origins, created_by)
			values ($1, $2, 'Protocol path', $3, array['http://127.0.0.1:3000/cb'],
			        array['authorization_code'], array['openid'], array[$4], $5)`,
			[]any{account, clientID, strings.Repeat("a", 64), origin, createdBy}},
		{`select anywaye.begin_account(null)`, nil},
		{`set local role identity_app`, nil},
	} {
		if _, err := conn.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("seeding the registration: %v\n%s", err, stmt.sql)
		}
	}

	store := NewStore(nil)
	read := db.Direct{Pool: conn}
	storage := NewStorage(store, nil, nil, nil, clock.System{}, read, "/oidc/login")

	client, err := storage.GetClientByClientID(ctx, clientID)
	if err != nil {
		t.Fatalf("Storage.GetClientByClientID with no account context: %v. On master this is "+
			"ErrNotFound: current_account_id() is NULL, so 00016's policy hides the row and "+
			"/oidc/authorize answers 400 'unable to retrieve client by id'", err)
	}
	if client.GetID() != clientID {
		t.Errorf("GetClientByClientID returned %q, want %q", client.GetID(), clientID)
	}

	origins, err := store.ActiveOrigins(ctx, conn)
	if err != nil {
		t.Fatalf("Store.ActiveOrigins with no account context: %v", err)
	}
	var found bool
	for _, o := range origins {
		if o == origin {
			found = true
		}
	}
	if !found {
		t.Errorf("Store.ActiveOrigins returned %v, which does not contain %s. Discovery's CORS "+
			"allow-list would not echo the registered origin", origins, origin)
	}

	// CreateAuthRequest resolves the client from the registration and then reads
	// the request back through a JOIN on oidc_clients. Both halves need the same
	// account-less read, which is why they are in this test together.
	created, err := storage.CreateAuthRequest(ctx, &oidc.AuthRequest{
		ClientID:            clientID,
		RedirectURI:         "http://127.0.0.1:3000/cb",
		ResponseType:        oidc.ResponseTypeCode,
		Scopes:              []string{ScopeOpenID},
		CodeChallenge:       "a-challenge",
		CodeChallengeMethod: oidc.CodeChallengeMethodS256,
	}, "")
	if err != nil {
		t.Fatalf("Storage.CreateAuthRequest with no account context: %v", err)
	}
	request, ok := created.(*AuthRequest)
	if !ok {
		t.Fatalf("CreateAuthRequest returned %T, want *AuthRequest", created)
	}
	if _, err := storage.AuthRequestByID(ctx, request.ID.String()); err != nil {
		t.Errorf("Storage.AuthRequestByID (the oidc_auth_requests JOIN on oidc_clients): %v", err)
	}

	// A session that DOES carry an account still cannot see another tenant's
	// registration, even though the protocol policy is permissive.
	if _, err := conn.Exec(ctx, `select anywaye.begin_account($1)`, stranger); err != nil {
		t.Fatalf("setting a stranger's account identity: %v", err)
	}
	if _, err := storage.GetClientByClientID(ctx, clientID); !errors.Is(err, ErrNotFound) {
		t.Errorf("with an unrelated account context, GetClientByClientID returned %v, want ErrNotFound: "+
			"the protocol policy must not be USING(true) for an authenticated session", err)
	}
}
