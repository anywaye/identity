package oidc

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

// boaxFixture is the database fixture for the declared BOAX client. It is kept
// separate from servicePrincipalFixture because a provisioner is built once and
// called repeatedly — the idempotency under test is across calls, not rows.
type boaxFixture struct {
	ctx     context.Context
	pool    dbtest.DBPool
	q       db.QuerierSource
	store   *Store
	prov    *BoaxClientProvisioner
	account id.UUID
	owner   id.UUID
}

func newBoaxFixture(t *testing.T) boaxFixture {
	t.Helper()
	pool := dbtest.Schema(t)
	ctx := t.Context()
	q := db.Direct{Pool: pool}
	store := NewStore(pool)
	prov := NewBoaxClientProvisioner(
		db.TxRunner{Pool: pool},
		store,
		outbox.NewStore(pool),
		clock.NewFake(storeTestNow),
	)
	f := boaxFixture{ctx: ctx, pool: pool, q: q, store: store, prov: prov,
		account: id.MustNew(), owner: id.MustNew()}
	f.seed(t)
	return f
}

func (f boaxFixture) seed(t *testing.T) {
	t.Helper()
	if _, err := f.q.Queryer().Exec(f.ctx,
		`INSERT INTO users (tenant_id, id, email, password_digest) VALUES ($1, $2, $3, $4)`,
		tenants.DefaultTenantID(), f.owner, dbtest.UniqueEmail(t), "digest"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.q.Queryer().Exec(f.ctx,
		`INSERT INTO accounts (id, name, slug) VALUES ($1, $2, $3)`,
		f.account, "boax provision test", "boax-"+f.account.String()[:8]); err != nil {
		t.Fatal(err)
	}
	if err := dbtest.BeginAccount(f.ctx, f.q.Queryer(), f.account.String()); err != nil {
		t.Fatalf("beginning account %s: %v", f.account, err)
	}
	if _, err := f.q.Queryer().Exec(f.ctx,
		`INSERT INTO account_users (account_id, user_id, role) VALUES ($1, $2, 'owner')`,
		f.account, f.owner); err != nil {
		t.Fatal(err)
	}
}

const boaxTestSecret = "an-injected-client-secret-of-at-least-32-bytes"

func TestBoaxClientProvisioningIsIdempotent(t *testing.T) {
	f := newBoaxFixture(t)
	spec := DefaultBoaxClientSpec(f.account, f.owner, boaxTestSecret)

	first, err := f.prov.Ensure(f.ctx, spec)
	if err != nil {
		t.Fatalf("first Ensure: %v", err)
	}
	if !first.Created || first.Rotated {
		t.Fatalf("first run = %+v, want created", first)
	}
	p := first.Principal
	if p.ClientID != BoaxClientID {
		t.Fatalf("client_id = %q, want %q", p.ClientID, BoaxClientID)
	}
	if !slices.Equal(p.Audiences, []string{AudienceBoax, AudienceBoaxSession}) {
		t.Fatalf("audiences = %v", p.Audiences)
	}
	if !slices.Equal(p.Scopes, []string{ScopeTunnelsWrite}) {
		t.Fatalf("scopes = %v", p.Scopes)
	}
	if p.SecretDigest != SecretDigest(boaxTestSecret) {
		t.Fatal("the injected secret was not digested into the row")
	}
	if !p.Active(storeTestNow) {
		t.Fatal("a freshly provisioned principal is not active")
	}

	second, err := f.prov.Ensure(f.ctx, spec)
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if second.Created || second.Rotated || second.Principal.ID != p.ID {
		t.Fatalf("second run = %+v, want the same row and no write", second)
	}
	list, err := f.store.ServicePrincipalsForAccount(f.ctx, f.q.Queryer(), f.account)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("%d principals after two runs, want 1", len(list))
	}
}

func TestBoaxClientCarriesTheTunnelAudienceAndClientCredentialsGrant(t *testing.T) {
	f := newBoaxFixture(t)
	spec := DefaultBoaxClientSpec(f.account, f.owner, boaxTestSecret)
	provisioned, err := f.prov.Ensure(f.ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !provisioned.Created {
		t.Fatal("the BOAX client was not created")
	}

	// The credential BOAX presents: client_id boax, the injected secret, and a
	// basic-auth token request exactly as internal/server/identitytoken.go sends.
	storage := NewStorage(f.store, NewProfileReader(), nil, nil, clock.NewFake(storeTestNow), f.q, "")
	client, err := storage.ClientCredentials(f.ctx, BoaxClientID, boaxTestSecret)
	if err != nil {
		t.Fatalf("ClientCredentials: %v", err)
	}
	if len(client.GrantTypes()) != 1 || string(client.GrantTypes()[0]) != GrantClientCredentials {
		t.Fatalf("grants = %v, want client_credentials", client.GrantTypes())
	}

	// boax is the audience of the shared relay; boax-session is the audience of
	// the per-sandbox session tunnel, and only the latter binds sandbox_id.
	for _, tt := range []struct {
		audience  string
		sandboxID string
		wantClaim bool
	}{
		{audience: AudienceBoax},
		{audience: AudienceBoaxSession, sandboxID: "sbx_01m8wy4v6af23vj1hw4hcpv5g", wantClaim: true},
	} {
		t.Run(tt.audience, func(t *testing.T) {
			ctx := WithTokenAudience(
				WithTokenDigest(WithTokenSandboxID(f.ctx, tt.sandboxID), SecretDigest(boaxTestSecret)),
				tt.audience,
			)
			request, err := storage.ClientCredentialsTokenRequest(ctx, BoaxClientID, []string{ScopeTunnelsWrite})
			if err != nil {
				t.Fatalf("ClientCredentialsTokenRequest: %v", err)
			}
			if len(request.GetAudience()) != 1 || request.GetAudience()[0] != tt.audience {
				t.Fatalf("audience = %v", request.GetAudience())
			}
			claims, err := storage.GetPrivateClaimsFromRequest(ctx, request, request.GetScopes())
			if err != nil {
				t.Fatal(err)
			}
			if claims["kind"] != "service" || claims["scope"] != ScopeTunnelsWrite || claims["account_id"] != f.account.String() {
				t.Fatalf("machine claims = %v", claims)
			}
			if got := claims["sandbox_id"]; (got != nil) != tt.wantClaim {
				t.Fatalf("sandbox_id = %v, want claim %v", got, tt.wantClaim)
			}
			if tt.wantClaim && claims["sandbox_id"] != tt.sandboxID {
				t.Fatalf("sandbox_id = %v", claims["sandbox_id"])
			}
		})
	}

	// The token endpoint refuses the audience BOAX did not register for it.
	wrong := WithTokenAudience(WithTokenDigest(f.ctx, SecretDigest(boaxTestSecret)), "another-service")
	if _, err := storage.ClientCredentialsTokenRequest(wrong, BoaxClientID, []string{ScopeTunnelsWrite}); err == nil {
		t.Fatal("an unregistered audience was accepted")
	}
}

func TestBoaxClientProvisioningRefusesDisabledAndInvalidStates(t *testing.T) {
	f := newBoaxFixture(t)
	tests := []struct {
		name string
		spec BoaxClientSpec
		want error
	}{
		{
			name: "no secret is a disabled provisioning, not a row with an empty digest",
			spec: DefaultBoaxClientSpec(f.account, f.owner, ""),
			want: ErrBoaxClientDisabled,
		},
		{
			name: "no owning account",
			spec: DefaultBoaxClientSpec(id.UUID{}, f.owner, boaxTestSecret),
			want: ErrBoaxClientInvalid,
		},
		{
			name: "no creator",
			spec: DefaultBoaxClientSpec(f.account, id.UUID{}, boaxTestSecret),
			want: ErrBoaxClientInvalid,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := f.prov.Ensure(f.ctx, tt.spec); !errors.Is(err, tt.want) {
				t.Fatalf("Ensure = %v, want %v", err, tt.want)
			}
		})
	}
	list, err := f.store.ServicePrincipalsForAccount(f.ctx, f.q.Queryer(), f.account)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("%d principals were written by refused calls", len(list))
	}
}

func TestBoaxClientProvisioningDoesNotResurrectARevokedPrincipal(t *testing.T) {
	f := newBoaxFixture(t)
	spec := DefaultBoaxClientSpec(f.account, f.owner, boaxTestSecret)
	created, err := f.prov.Ensure(f.ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.RevokeServicePrincipal(f.ctx, f.q.Queryer(), f.account, created.Principal.ID, f.owner, storeTestNow, "compromised"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.prov.Ensure(f.ctx, spec); !errors.Is(err, ErrBoaxClientInactive) {
		t.Fatalf("Ensure on a revoked principal = %v, want %v", err, ErrBoaxClientInactive)
	}
}

func TestBoaxClientProvisioningRotatesAnInjectedSecret(t *testing.T) {
	f := newBoaxFixture(t)
	spec := DefaultBoaxClientSpec(f.account, f.owner, boaxTestSecret)
	first, err := f.prov.Ensure(f.ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := f.prov.Ensure(f.ctx, DefaultBoaxClientSpec(f.account, f.owner, "a-second-injected-secret-of-32-bytes"))
	if err != nil {
		t.Fatalf("Ensure with a new secret: %v", err)
	}
	if !rotated.Rotated || rotated.Created || rotated.Principal.ID != first.Principal.ID {
		t.Fatalf("rotation = %+v, want the same row rotated", rotated)
	}
	if rotated.Principal.SecretDigest == first.Principal.SecretDigest {
		t.Fatal("the digest did not change")
	}
	storage := NewStorage(f.store, NewProfileReader(), nil, nil, clock.NewFake(storeTestNow), f.q, "")
	if _, err := storage.ClientCredentials(f.ctx, BoaxClientID, boaxTestSecret); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("the old secret still works: %v", err)
	}
	if _, err := storage.ClientCredentials(f.ctx, BoaxClientID, "a-second-injected-secret-of-32-bytes"); err != nil {
		t.Fatalf("the new secret was refused: %v", err)
	}
}

func TestBoaxClientProvisioningRefusesAttributeDrift(t *testing.T) {
	f := newBoaxFixture(t)
	// A row that already owns client_id boax but was registered for a different
	// audience is drift, not something to overwrite with our own declaration.
	if _, err := f.store.CreateServicePrincipal(f.ctx, f.q.Queryer(), CreateServicePrincipalParams{
		AccountID: f.account, CreatedBy: f.owner, ClientID: BoaxClientID,
		Name: "BOAX tunnels", SecretDigest: SecretDigest(boaxTestSecret),
		Scopes: []string{ScopeTunnelsWrite}, Audiences: []string{"another-service"},
		CreatedAt: storeTestNow, ExpiresAt: storeTestNow.Add(365 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.prov.Ensure(f.ctx, DefaultBoaxClientSpec(f.account, f.owner, boaxTestSecret)); !errors.Is(err, ErrBoaxClientAttributesMismatch) {
		t.Fatalf("Ensure on a drifted row = %v, want %v", err, ErrBoaxClientAttributesMismatch)
	}
}
