package oidc

import (
	"errors"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/id"
)

func newClientCredentialsFixture(t *testing.T) (servicePrincipalFixture, *Storage) {
	t.Helper()
	f := newServicePrincipalFixture(t)
	f.seed(t, f.account, f.owner)
	clk := clock.NewFake(storeTestNow)
	storage := NewStorage(f.store, nil, nil, nil, clk, f.querier, "")
	return f, storage
}

func TestClientCredentialsAuthorizesOnlyLivePrincipals(t *testing.T) {
	f, storage := newClientCredentialsFixture(t)
	created, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: "Relay",
		Scopes: []string{ScopeTunnelsWrite}, Audiences: []string{AudienceBoax},
	})
	if err != nil {
		t.Fatal(err)
	}

	client, err := storage.ClientCredentials(f.ctx, created.Principal.ClientID, created.Secret)
	if err != nil {
		t.Fatalf("ClientCredentials: %v", err)
	}
	if len(client.GrantTypes()) != 1 || string(client.GrantTypes()[0]) != GrantClientCredentials {
		t.Fatalf("grants = %v, want client_credentials", client.GrantTypes())
	}
	if client.AccessTokenType() != op.AccessTokenTypeJWT {
		t.Fatalf("machine tokens must be signed JWTs, got %v", client.AccessTokenType())
	}
	if _, err := storage.ClientCredentials(f.ctx, created.Principal.ClientID, "wrong-secret"); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("wrong secret: %v", err)
	}

	if _, err := f.service.Revoke(f.ctx, f.account, created.Principal.ID, f.owner, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.ClientCredentials(f.ctx, created.Principal.ClientID, created.Secret); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("revoked principal still authorized: %v", err)
	}
}

func TestClientCredentialsHonoursRequestedTTL(t *testing.T) {
	f, storage := newClientCredentialsFixture(t)
	created, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: "Session relay",
		Scopes: []string{ScopeTunnelsWrite}, Audiences: []string{AudienceBoaxSession},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithTokenTTL(WithTokenSandboxID(
		WithTokenAudience(WithTokenDigest(f.ctx, SecretDigest(created.Secret)), AudienceBoaxSession),
		"sbx_01m8wy4v6af23vj1hw4hcpv5g",
	), 3600)
	request, err := storage.ClientCredentialsTokenRequest(ctx, created.Principal.ClientID, []string{ScopeTunnelsWrite})
	if err != nil {
		t.Fatal(err)
	}
	_, expiresAt, err := storage.CreateAccessToken(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if !expiresAt.Equal(storeTestNow.Add(time.Hour)) {
		t.Fatalf("expiry = %v, want one hour", expiresAt)
	}
}

func TestClientCredentialsBindsSessionTunnelToSandbox(t *testing.T) {
	f, storage := newClientCredentialsFixture(t)
	created, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: "Session relay",
		Scopes: []string{ScopeTunnelsWrite}, Audiences: []string{AudienceBoaxSession},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithTokenSandboxID(
		WithTokenAudience(WithTokenDigest(f.ctx, SecretDigest(created.Secret)), AudienceBoaxSession),
		"sbx_01m8wy4v6af23vj1hw4hcpv5g",
	)
	request, err := storage.ClientCredentialsTokenRequest(ctx, created.Principal.ClientID, []string{ScopeTunnelsWrite})
	if err != nil {
		t.Fatalf("ClientCredentialsTokenRequest: %v", err)
	}
	claims, err := storage.GetPrivateClaimsFromRequest(ctx, request, request.GetScopes())
	if err != nil {
		t.Fatal(err)
	}
	if claims["sandbox_id"] != "sbx_01m8wy4v6af23vj1hw4hcpv5g" {
		t.Fatalf("session claims = %v", claims)
	}
	if claims["account_id"] != f.account.String() {
		t.Fatalf("session token lost the account: %v", claims)
	}

	missing := WithTokenAudience(WithTokenDigest(f.ctx, SecretDigest(created.Secret)), AudienceBoaxSession)
	if _, err := storage.ClientCredentialsTokenRequest(missing, created.Principal.ClientID, []string{ScopeTunnelsWrite}); err == nil {
		t.Fatal("a session tunnel token was minted without a sandbox")
	}
	bad := WithTokenSandboxID(missing, "bad sandbox id")
	if _, err := storage.ClientCredentialsTokenRequest(bad, created.Principal.ClientID, []string{ScopeTunnelsWrite}); err == nil {
		t.Fatal("a session tunnel token was minted with an unsafe sandbox id")
	}
}

func TestClientCredentialsNarrowsScopesAndAudience(t *testing.T) {
	f, storage := newClientCredentialsFixture(t)
	created, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: "Relay",
		Scopes: []string{ScopeTunnelsWrite}, Audiences: []string{AudienceBoax},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithTokenAudience(WithTokenDigest(f.ctx, SecretDigest(created.Secret)), AudienceBoax)

	request, err := storage.ClientCredentialsTokenRequest(ctx, created.Principal.ClientID, []string{ScopeTunnelsWrite})
	if err != nil {
		t.Fatalf("ClientCredentialsTokenRequest: %v", err)
	}
	if request.GetSubject() != created.Principal.ID.String() {
		t.Fatalf("subject = %q, want the principal row id", request.GetSubject())
	}
	if len(request.GetAudience()) != 1 || request.GetAudience()[0] != AudienceBoax {
		t.Fatalf("audience = %v", request.GetAudience())
	}
	claims, err := storage.GetPrivateClaimsFromRequest(ctx, request, request.GetScopes())
	if err != nil {
		t.Fatal(err)
	}
	if claims["kind"] != "service" || claims["account_id"] != f.account.String() || claims["scope"] != ScopeTunnelsWrite {
		t.Fatalf("machine claims = %v", claims)
	}

	jti, expiresAt, err := storage.CreateAccessToken(ctx, request)
	if err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	if jti == "" || !expiresAt.Equal(storeTestNow.Add(AccessTokenTTL)) {
		t.Fatalf("jti=%q expiry=%v", jti, expiresAt)
	}
	// No access-token row: revocation means no new grants, not a swept jti.
	parsed, err := id.Parse(jti)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.AccessToken(f.ctx, f.querier.Queryer(), parsed); !errors.Is(err, ErrNoAccessToken) {
		t.Fatalf("machine token unexpectedly has a row: %v", err)
	}

	bad := WithTokenAudience(ctx, "other")
	if _, err := storage.ClientCredentialsTokenRequest(bad, created.Principal.ClientID, []string{ScopeTunnelsWrite}); err == nil {
		t.Fatal("an unregistered audience was accepted")
	}
	if _, err := storage.ClientCredentialsTokenRequest(ctx, created.Principal.ClientID, []string{ScopeOpenID}); err == nil {
		t.Fatal("a user scope was granted to a machine")
	}
}
