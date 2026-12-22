package oidc

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/anywaye/identity/internal/platform/id"
)

func TestMintAccountTokenSignsTheAccountScopedClaimSet(t *testing.T) {
	t.Parallel()

	provider := newTestProvider(t)
	subject := id.MustNew()
	account := id.MustNew()
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)

	tenantID := id.MustNew()
	minted, err := provider.MintAccountToken(subject, account, tenantID, "billing", now)
	if err != nil {
		t.Fatalf("MintAccountToken: %v", err)
	}

	jwksJSON, err := provider.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(jwksJSON, &set); err != nil {
		t.Fatalf("the published key set does not parse: %v", err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("the key set has %d keys, want 1", len(set.Keys))
	}

	parsed, err := jwt.ParseSigned(minted.Token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("the token does not parse as a JWS: %v", err)
	}
	if got := parsed.Headers[0].KeyID; got != set.Keys[0].KeyID {
		t.Errorf("kid = %q, want the published %q — a verifier selects the key by this", got, set.Keys[0].KeyID)
	}

	var claims struct {
		jwt.Claims
		AccountID string `json:"account_id"`
		TenantID  string `json:"tenant_id"`
		Accounts  []any  `json:"accounts"`
	}
	if err := parsed.Claims(set.Keys[0].Key, &claims); err != nil {
		t.Fatalf("the signature does not verify against the published key: %v", err)
	}

	if err := claims.Validate(jwt.Expected{Issuer: "https://identity.test", AnyAudience: jwt.Audience{"billing"}, Time: now}); err != nil {
		t.Errorf("the standard claims do not validate: %v", err)
	}
	if claims.Subject != subject.String() {
		t.Errorf("sub = %q, want %q", claims.Subject, subject)
	}
	if claims.AccountID != account.String() {
		t.Errorf("account_id = %q, want %q — singular, and the one that was asked for", claims.AccountID, account)
	}
	if claims.TenantID != tenantID.String() {
		t.Errorf("tenant_id = %q, want %q — the tenant whose session minted this token", claims.TenantID, tenantID)
	}
	if len(claims.Accounts) != 0 {
		t.Errorf("the token carries %d accounts; it must name exactly one account and no array", len(claims.Accounts))
	}
	if claims.ID == "" {
		t.Error("jti is empty; two tokens minted in the same second must not be the same token")
	}
	if want := now.Add(AccountTokenTTL); !minted.ExpiresAt.Equal(want) {
		t.Errorf("expires at %s, want %s", minted.ExpiresAt, want)
	}
	if got := time.Unix(claims.Expiry.Time().Unix(), 0).UTC(); !got.Equal(now.Add(AccountTokenTTL)) {
		t.Errorf("exp = %s, want %s", got, now.Add(AccountTokenTTL))
	}
	if got := time.Unix(claims.IssuedAt.Time().Unix(), 0).UTC(); !got.Equal(now) {
		t.Errorf("iat = %s, want %s — the caller's clock, not a second reading", got, now)
	}
}

func TestMintAccountTokenIsUniquePerCall(t *testing.T) {
	t.Parallel()

	provider := newTestProvider(t)
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)

	first, err := provider.MintAccountToken(id.MustNew(), id.MustNew(), id.MustNew(), "billing", now)
	if err != nil {
		t.Fatalf("first mint: %v", err)
	}
	second, err := provider.MintAccountToken(id.MustNew(), id.MustNew(), id.MustNew(), "billing", now)
	if err != nil {
		t.Fatalf("second mint: %v", err)
	}
	if first.Token == second.Token {
		t.Error("two mints produced one token")
	}
}

const harnessAudience = "harness"

func mintedClaimMap(t *testing.T, provider *Provider, token string) map[string]json.RawMessage {
	t.Helper()

	jwksJSON, err := provider.JWKS()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(jwksJSON, &set); err != nil {
		t.Fatalf("the published key set does not parse: %v", err)
	}
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("the token does not parse as a JWS: %v", err)
	}
	var claims map[string]json.RawMessage
	if err := parsed.Claims(set.Keys[0].Key, &claims); err != nil {
		t.Fatalf("the signature does not verify against the published key: %v", err)
	}
	return claims
}

func claimString(t *testing.T, claims map[string]json.RawMessage, name string) string {
	t.Helper()

	raw, present := claims[name]
	if !present {
		t.Fatalf("the token has no %q claim: %v", name, claims)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("the %q claim is not a string: %v", name, err)
	}
	return value
}

func TestMintHarnessRunTokenCarriesTheRunClaimsAndABoundedExpiry(t *testing.T) {
	t.Parallel()

	provider := newTestProvider(t)
	subject, account := id.MustNew(), id.MustNew()
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)

	minted, err := provider.MintHarnessRunToken(subject, account, id.MustNew(), "run-42", "accounts:read sessions:write", now)
	if err != nil {
		t.Fatalf("MintHarnessRunToken: %v", err)
	}
	claims := mintedClaimMap(t, provider, minted.Token)

	if got := claimString(t, claims, "aud"); got != harnessAudience {
		t.Errorf("aud = %q, want %q", got, harnessAudience)
	}
	if got := claimString(t, claims, "account_id"); got != account.String() {
		t.Errorf("account_id = %q, want %q — one account, named at mint time", got, account)
	}
	if got := claimString(t, claims, "run_id"); got != "run-42" {
		t.Errorf("run_id = %q, want run-42", got)
	}
	// The fleet reads both names: core asks for scopes, gateway's JWT
	// middleware reads scope. A harness run token must say the same thing
	// through both, byte for byte.
	if got := claimString(t, claims, "scopes"); got != "accounts:read sessions:write" {
		t.Errorf("scopes = %q, want the capability set", got)
	}
	if got := claimString(t, claims, "scope"); got != claimString(t, claims, "scopes") {
		t.Errorf("scope = %q and scopes = %q; a receiver's answer must not depend on which name it reads", got, claimString(t, claims, "scopes"))
	}
	if _, present := claims["accounts"]; present {
		t.Error("the token carries an accounts array; a run token names exactly one account")
	}

	var exp int64
	if err := json.Unmarshal(claims["exp"], &exp); err != nil {
		t.Fatalf("exp is not a number: %v", err)
	}
	if want := now.Add(AccountTokenTTL).Unix(); exp != want {
		t.Errorf("exp = %d, want %d — the 15-minute ceiling", exp, want)
	}
	if exp > now.Add(AccountTokenTTL).Unix() || exp <= now.Unix() {
		t.Errorf("exp = %d is not bounded by %s and the mint instant", exp, AccountTokenTTL)
	}
	if !minted.ExpiresAt.Equal(now.Add(AccountTokenTTL)) {
		t.Errorf("expires_at = %s, want %s", minted.ExpiresAt, now.Add(AccountTokenTTL))
	}
}

func TestMintAccountTokenStillCarriesNoRunClaims(t *testing.T) {
	t.Parallel()

	provider := newTestProvider(t)
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	minted, err := provider.MintAccountToken(id.MustNew(), id.MustNew(), id.MustNew(), "billing", now)
	if err != nil {
		t.Fatalf("MintAccountToken: %v", err)
	}
	claims := mintedClaimMap(t, provider, minted.Token)

	for _, name := range []string{"run_id", "scope", "scopes"} {
		if _, present := claims[name]; present {
			t.Errorf("a billing token carries %q; the run claims are for the harness audience only", name)
		}
	}
	if got := claimString(t, claims, "account_id"); got == "" {
		t.Error("the billing token lost its account_id")
	}
}

func TestMintHarnessRunTokenRefusesTheThreeMissingPieces(t *testing.T) {
	t.Parallel()

	provider := newTestProvider(t)
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	account := id.MustNew()

	tests := []struct {
		name    string
		account id.UUID
		runID   string
		scope   string
		want    error
	}{
		{"no account", id.UUID{}, "run-42", "accounts:read", ErrNoAccountID},
		{"no run id", account, "", "accounts:read", ErrRunIDRequired},
		{"no capability", account, "run-42", "", ErrCapabilityRequired},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := provider.MintHarnessRunToken(id.MustNew(), tt.account, id.MustNew(), tt.runID, tt.scope, now); !errors.Is(err, tt.want) {
				t.Fatalf("MintHarnessRunToken = %v, want %v. A run token without an account, a run id, or an explicit capability is not a harness credential", err, tt.want)
			}
		})
	}
}
