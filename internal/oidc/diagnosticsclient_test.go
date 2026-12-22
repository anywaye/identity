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

// diagnosticsProvisionFixture is kept separate from the service-principal
// fixture because a provisioner is built once and called repeatedly: the
// idempotency under test is across calls, not rows.
type diagnosticsProvisionFixture struct {
	ctx     context.Context
	pool    db.Pool
	q       db.QuerierSource
	store   *Store
	prov    *DiagnosticsClientProvisioner
	account id.UUID
	owner   id.UUID
}

func newDiagnosticsProvisionFixture(t *testing.T) diagnosticsProvisionFixture {
	t.Helper()
	pool := dbtest.Schema(t)
	ctx := t.Context()
	q := db.Direct{Pool: pool}
	store := NewStore(pool)
	prov := NewDiagnosticsClientProvisioner(
		db.TxRunner{Pool: pool},
		store,
		outbox.NewStore(pool),
		clock.NewFake(storeTestNow),
	)
	f := diagnosticsProvisionFixture{ctx: ctx, pool: pool, q: q, store: store, prov: prov,
		account: id.MustNew(), owner: id.MustNew()}
	f.seed(t)
	return f
}

func (f diagnosticsProvisionFixture) seed(t *testing.T) {
	t.Helper()
	if _, err := f.q.Queryer().Exec(f.ctx,
		`INSERT INTO users (tenant_id, id, email, password_digest) VALUES ($1, $2, $3, $4)`,
		tenants.DefaultTenantID(), f.owner, dbtest.UniqueEmail(t), "digest"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.q.Queryer().Exec(f.ctx,
		`INSERT INTO accounts (id, name, slug) VALUES ($1, $2, $3)`,
		f.account, "diagnostics provision test", "diag-prov-"+f.account.String()[:8]); err != nil {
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

const diagnosticsTestSecret = "an-injected-diagnostics-secret-of-32-bytes"

func TestDiagnosticsClientProvisioningCreatesTheExactDeclarationThenNoOps(t *testing.T) {
	f := newDiagnosticsProvisionFixture(t)
	spec := DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret)

	first, err := f.prov.Ensure(f.ctx, spec)
	if err != nil {
		t.Fatalf("first Ensure: %v", err)
	}
	if !first.Created || first.Rotated {
		t.Fatalf("first run = %+v, want created", first)
	}
	p := first.Principal
	if p.ClientID != DiagnosticsClientID {
		t.Fatalf("client_id = %q, want %q", p.ClientID, DiagnosticsClientID)
	}
	if !slices.Equal(p.Scopes, []string{ScopeDiagnosticsRead}) {
		t.Fatalf("scopes = %v, want exactly %s", p.Scopes, ScopeDiagnosticsRead)
	}
	if !slices.Equal(p.Audiences, []string{AudienceHarness}) {
		t.Fatalf("audiences = %v, want exactly %s", p.Audiences, AudienceHarness)
	}
	if p.SecretDigest != SecretDigest(diagnosticsTestSecret) {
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

func TestDiagnosticsClientProvisioningRotatesAnInjectedSecret(t *testing.T) {
	f := newDiagnosticsProvisionFixture(t)
	spec := DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret)
	first, err := f.prov.Ensure(f.ctx, spec)
	if err != nil {
		t.Fatal(err)
	}

	const rotatedSecret = "a-second-injected-diagnostics-secret-of-32"
	rotated, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, rotatedSecret))
	if err != nil {
		t.Fatalf("Ensure with a new secret: %v", err)
	}
	if !rotated.Rotated || rotated.Created || rotated.Principal.ID != first.Principal.ID {
		t.Fatalf("rotation = %+v, want the same row rotated", rotated)
	}
	if rotated.Principal.SecretDigest == first.Principal.SecretDigest {
		t.Fatal("the digest did not change")
	}

	storage := NewStorage(f.store, nil, nil, nil, clock.NewFake(storeTestNow), f.q, "")
	if _, err := storage.ClientCredentials(f.ctx, DiagnosticsClientID, diagnosticsTestSecret); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("the old secret still works: %v", err)
	}
	if _, err := storage.ClientCredentials(f.ctx, DiagnosticsClientID, rotatedSecret); err != nil {
		t.Fatalf("the new secret was refused: %v", err)
	}
}

func TestDiagnosticsClientProvisioningRefusesAttributeDrift(t *testing.T) {
	tests := []struct {
		name      string
		scopes    []string
		audiences []string
	}{
		{name: "a write scope", scopes: []string{ScopeTunnelsWrite}, audiences: []string{AudienceHarness}},
		{name: "two scopes", scopes: []string{ScopeDiagnosticsRead, ScopeTunnelsWrite}, audiences: []string{AudienceHarness}},
		{name: "another audience", scopes: []string{ScopeDiagnosticsRead}, audiences: []string{AudienceBoax}},
		{name: "an extra audience", scopes: []string{ScopeDiagnosticsRead}, audiences: []string{AudienceHarness, AudienceBoax}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newDiagnosticsProvisionFixture(t)
			if _, err := f.store.CreateServicePrincipal(f.ctx, f.q.Queryer(), CreateServicePrincipalParams{
				AccountID: f.account, CreatedBy: f.owner, ClientID: DiagnosticsClientID,
				Name: diagnosticsClientName, SecretDigest: SecretDigest(diagnosticsTestSecret),
				Scopes: tt.scopes, Audiences: tt.audiences,
				CreatedAt: storeTestNow, ExpiresAt: storeTestNow.Add(365 * 24 * time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, "a-different-injected-secret-32-bytes")); !errors.Is(err, ErrDiagnosticsClientAttributesMismatch) {
				t.Fatalf("Ensure on a drifted row = %v, want %v", err, ErrDiagnosticsClientAttributesMismatch)
			}
			existing, err := f.store.ServicePrincipalByClientID(f.ctx, f.q.Queryer(), DiagnosticsClientID)
			if err != nil {
				t.Fatal(err)
			}
			if existing.SecretDigest != SecretDigest(diagnosticsTestSecret) {
				t.Fatal("a refused drift widened or rotated the credential")
			}
		})
	}
}

func TestDiagnosticsClientProvisioningDoesNotResurrectADeadPrincipal(t *testing.T) {
	t.Run("revoked", func(t *testing.T) {
		f := newDiagnosticsProvisionFixture(t)
		created, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.RevokeServicePrincipal(f.ctx, f.q.Queryer(), f.account, created.Principal.ID,
			f.owner, storeTestNow, "compromised"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret)); !errors.Is(err, ErrDiagnosticsClientInactive) {
			t.Fatalf("Ensure on a revoked principal = %v, want %v", err, ErrDiagnosticsClientInactive)
		}
	})

	t.Run("expired", func(t *testing.T) {
		f := newDiagnosticsProvisionFixture(t)
		if _, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret)); err != nil {
			t.Fatal(err)
		}
		// Advance the injected clock past the row's lifetime rather than
		// writing an expires_at before created_at, which the table CHECK forbids.
		late := NewDiagnosticsClientProvisioner(
			db.TxRunner{Pool: f.pool}, f.store, outbox.NewStore(f.pool),
			clock.NewFake(storeTestNow.Add(366*24*time.Hour)),
		)
		if _, err := late.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret)); !errors.Is(err, ErrDiagnosticsClientInactive) {
			t.Fatalf("Ensure on an expired principal = %v, want %v", err, ErrDiagnosticsClientInactive)
		}
	})
}

func TestDiagnosticsClientProvisioningRefusesDisabledAndInvalidStates(t *testing.T) {
	f := newDiagnosticsProvisionFixture(t)
	tests := []struct {
		name string
		spec DiagnosticsClientSpec
		want error
	}{
		{
			name: "no secret is a disabled provisioning, not a row with an empty digest",
			spec: DefaultDiagnosticsClientSpec(f.account, f.owner, ""),
			want: ErrDiagnosticsClientDisabled,
		},
		{
			name: "no owning account",
			spec: DefaultDiagnosticsClientSpec(id.UUID{}, f.owner, diagnosticsTestSecret),
			want: ErrDiagnosticsClientInvalid,
		},
		{
			name: "no creator",
			spec: DefaultDiagnosticsClientSpec(f.account, id.UUID{}, diagnosticsTestSecret),
			want: ErrDiagnosticsClientInvalid,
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

func TestDiagnosticsClientUsesTheServicePrincipalLedger(t *testing.T) {
	f := newDiagnosticsProvisionFixture(t)
	first, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, "a-second-injected-diagnostics-secret-of-32")); err != nil {
		t.Fatal(err)
	}

	rows, err := f.pool.Query(f.ctx,
		`select type from outbox_events where subject = $1`, first.Principal.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var created, rotated int
	for rows.Next() {
		var typ string
		if err := rows.Scan(&typ); err != nil {
			t.Fatal(err)
		}
		switch typ {
		case outbox.EventServicePrincipalCreated:
			created++
		case outbox.EventServicePrincipalRotated:
			rotated++
		default:
			t.Errorf("a second ledger was written for the principal: %s", typ)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if created != 1 || rotated != 1 {
		t.Errorf("created=%d rotated=%d, want one of each", created, rotated)
	}
}

func TestProvisionedDiagnosticsPrincipalMintsTheDeclaredToken(t *testing.T) {
	f := newDiagnosticsProvisionFixture(t)
	created, err := f.prov.Ensure(f.ctx, DefaultDiagnosticsClientSpec(f.account, f.owner, diagnosticsTestSecret))
	if err != nil {
		t.Fatal(err)
	}

	storage := NewStorage(f.store, nil, nil, nil, clock.NewFake(storeTestNow), f.q, "")
	ctx := WithTokenReason(WithTokenTraceID(
		WithTokenAudience(WithTokenDigest(f.ctx, SecretDigest(diagnosticsTestSecret)), AudienceHarness),
		"trace-diag-provision"), "investigate the 500 spike")
	request, err := storage.ClientCredentialsTokenRequest(ctx, DiagnosticsClientID, []string{ScopeDiagnosticsRead})
	if err != nil {
		t.Fatalf("the provisioned principal cannot mint: %v", err)
	}
	if got := request.GetSubject(); got != created.Principal.ID.String() {
		t.Errorf("sub = %q, want the principal row id, not a user", got)
	}
	if got := request.GetAudience(); !slices.Equal(got, []string{AudienceHarness}) {
		t.Errorf("aud = %v", got)
	}
	claims, err := storage.GetPrivateClaimsFromRequest(ctx, request, request.GetScopes())
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"scope":      ScopeDiagnosticsRead,
		"account_id": f.account.String(),
		"kind":       "service",
		"reason":     "investigate the 500 spike",
		"trace_id":   "trace-diag-provision",
	} {
		if got, _ := claims[name].(string); got != want {
			t.Errorf("claim %s = %q, want %q", name, got, want)
		}
	}
}
