package oidc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

type servicePrincipalFixture struct {
	store   *Store
	service *ServicePrincipalService
	querier db.QuerierSource
	ctx     context.Context
	account id.UUID
	other   id.UUID
	owner   id.UUID
}

func newServicePrincipalFixture(t *testing.T) servicePrincipalFixture {
	t.Helper()
	pool := dbtest.Schema(t)
	ctx := t.Context()
	q := db.Direct{Pool: pool}
	clk := clock.NewFake(storeTestNow)
	store := NewStore(pool)
	return servicePrincipalFixture{
		store:   store,
		service: NewServicePrincipalService(db.TxRunner{Pool: pool}, store, outbox.NewStore(pool), clk, q),
		querier: q,
		ctx:     ctx,
		account: id.MustNew(),
		other:   id.MustNew(),
		owner:   id.MustNew(),
	}
}

func (f servicePrincipalFixture) seed(t *testing.T, account, owner id.UUID) {
	t.Helper()
	email := dbtest.UniqueEmail(t)
	if _, err := f.querier.Queryer().Exec(f.ctx,
		`INSERT INTO users (tenant_id, id, email, password_digest) VALUES ($1, $2, $3, $4)`,
		tenants.DefaultTenantID(), owner, email, "digest"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.querier.Queryer().Exec(f.ctx,
		`INSERT INTO accounts (id, name, slug) VALUES ($1, $2, $3)`,
		account, "service principal test", "sp-"+account.String()[:8]); err != nil {
		t.Fatal(err)
	}
	if err := dbtest.BeginAccount(f.ctx, f.querier.Queryer(), account.String()); err != nil {
		t.Fatalf("beginning account %s: %v", account, err)
	}
	if _, err := f.querier.Queryer().Exec(f.ctx,
		`INSERT INTO account_users (account_id, user_id, role) VALUES ($1, $2, 'owner')`, account, owner); err != nil {
		t.Fatal(err)
	}
}

func TestServicePrincipalLifecycle(t *testing.T) {
	f := newServicePrincipalFixture(t)
	f.seed(t, f.account, f.owner)

	created, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: "Laptop",
		Scopes: []string{ScopeTunnelsWrite}, Audiences: []string{AudienceBoax},
		TTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(created.Secret) < 32 || len(created.Principal.SecretDigest) != 64 {
		t.Fatalf("secret was not returned once and digested: %+v", created)
	}
	if !created.Principal.Active(storeTestNow) {
		t.Fatal("a fresh principal is not active")
	}
	list, err := f.service.List(f.ctx, f.account)
	if err != nil || len(list) != 1 || list[0].ID != created.Principal.ID {
		t.Fatalf("List %+v %v", list, err)
	}
	got, err := f.service.Get(f.ctx, f.account, created.Principal.ID)
	if err != nil || got.ClientID != created.Principal.ClientID {
		t.Fatalf("Get %+v %v", got, err)
	}
	if _, err := f.service.Get(f.ctx, f.other, created.Principal.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-account Get: %v", err)
	}
	if _, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: "Laptop",
		Scopes: []string{ScopeTunnelsWrite}, Audiences: []string{AudienceBoax},
	}); err == nil {
		t.Fatal("two live principals shared a name; the unique live-name index did not fire")
	}
	revoked, err := f.service.Revoke(f.ctx, f.account, created.Principal.ID, f.owner, "lost")
	if err != nil || !revoked.RevokedAt.Equal(storeTestNow) {
		t.Fatalf("Revoke %+v %v", revoked, err)
	}
}

func TestServicePrincipalRotationAndValidation(t *testing.T) {
	tests := []struct {
		name      string
		scopes    []string
		audiences []string
		wantErr   bool
	}{
		{name: "valid", scopes: []string{ScopeTunnelsWrite}, audiences: []string{AudienceBoax}},
		{name: "session audience", scopes: []string{ScopeTunnelsWrite}, audiences: []string{AudienceBoaxSession}},
		{name: "feedback scope with gateway audience", scopes: []string{ScopeFeedbackWrite}, audiences: []string{AudienceGateway}},
		{name: "no scopes", audiences: []string{AudienceBoax}, wantErr: true},
		{name: "user scope", scopes: []string{ScopeOpenID}, audiences: []string{AudienceBoax}, wantErr: true},
		{name: "no audience", scopes: []string{ScopeTunnelsWrite}, wantErr: true},
		{name: "wrong audience", scopes: []string{ScopeTunnelsWrite}, audiences: []string{"other"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newServicePrincipalFixture(t)
			f.seed(t, f.account, f.owner)
			out, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
				AccountID: f.account, CreatedBy: f.owner, Name: tt.name,
				Scopes: tt.scopes, Audiences: tt.audiences,
			})
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected a validation refusal")
				}
				return
			}
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			rotated, err := f.service.Rotate(f.ctx, f.account, out.Principal.ID, f.owner)
			if err != nil {
				t.Fatalf("Rotate: %v", err)
			}
			if rotated.Secret == out.Secret || rotated.Principal.SecretDigest == out.Principal.SecretDigest {
				t.Fatal("rotation did not replace the credential")
			}
		})
	}
}
