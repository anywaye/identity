package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/accounts"
	"github.com/anywaye/identity/internal/apikeys"
	"github.com/anywaye/identity/internal/oidc"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

func sessionTokenRouter(t *testing.T, tenancy Tenancy, provider OIDC, now time.Time) (http.Handler, *fakeAuth) {
	t.Helper()

	auth := newFakeAuth()
	return New(nil,
		WithAuth(auth),
		WithTenancy(tenancy),
		WithOIDC(provider),
		WithClock(fixedClock{now: now}),
	), auth
}

func TestMintSessionTokenBindsTheResolvedTenantIntoTheMintedToken(t *testing.T) {
	tenantID := id.MustNew()
	accountID := id.MustNew()
	tenancy := newFakeTenancy()
	tenancy.role = accounts.RoleMember
	provider := newFakeOIDC()
	resolver := &fakeTenantResolver{byKey: map[string]tenants.Resolution{
		"kawibot": {Tenant: tenants.Tenant{ID: tenantID, Key: "kawibot"}},
	}}
	auth := newFakeAuth()
	now := time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC)
	handler := New(nil,
		WithAuth(auth),
		WithTenancy(tenancy),
		WithOIDC(provider),
		WithTenantResolver(resolver),
		WithClock(fixedClock{now: now}),
	)

	rec := requestAs(t, handler, auth.token, http.MethodPost,
		"/v1/session/tokens?application=kawibot",
		`{"account_id":"`+accountID.String()+`","audience":"billing"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	if len(provider.minted) != 1 || provider.minted[0].tenantID != tenantID {
		t.Fatalf("minted tenant ids = %+v, want [%s]", provider.minted, tenantID)
	}
	if len(resolver.called) != 1 || resolver.called[0].key != "kawibot" {
		t.Errorf("the resolver was called with %+v, want key kawibot", resolver.called)
	}
}

func TestMintSessionTokenMintsForTheAccountTheCallerNamed(t *testing.T) {
	accountID := id.MustNew()
	tenancy := newFakeTenancy()
	tenancy.role = accounts.RoleMember
	provider := newFakeOIDC()
	now := time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC)

	handler, auth := sessionTokenRouter(t, tenancy, provider, now)
	rec := requestAs(t, handler, auth.token, http.MethodPost, "/v1/session/tokens",
		`{"account_id":"`+accountID.String()+`","audience":"billing"}`)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}

	var body mintedSessionTokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the body is not the exchange's response: %v\n%s", err, rec.Body)
	}
	if body.Token != "fake-minted-token" {
		t.Errorf("token = %q, want the provider's own", body.Token)
	}
	if want := now.Add(oidc.AccountTokenTTL); !body.ExpiresAt.Equal(want) {
		t.Errorf("expires_at = %s, want %s — the provider's expiry, through the service's clock", body.ExpiresAt, want)
	}

	if len(provider.minted) != 1 {
		t.Fatalf("the provider was asked %d times, want 1", len(provider.minted))
	}
	request := provider.minted[0]
	if request.subject != auth.user.ID {
		t.Errorf("subject = %s, want the session's user %s", request.subject, auth.user.ID)
	}
	if request.accountID != accountID {
		t.Errorf("account = %s, want the account the body named %s", request.accountID, accountID)
	}
	if request.audience != "billing" {
		t.Errorf("audience = %q, want billing", request.audience)
	}
	if !request.at.Equal(now) {
		t.Errorf("minted at %s, want %s", request.at, now)
	}
}

func TestMintSessionTokenIsAbsentForAnAccountTheCallerIsNotIn(t *testing.T) {
	tenancy := newFakeTenancy()
	tenancy.getErr = accounts.ErrNotAMember
	provider := newFakeOIDC()

	handler, auth := sessionTokenRouter(t, tenancy, provider, testInstant)
	rec := requestAs(t, handler, auth.token, http.MethodPost, "/v1/session/tokens",
		`{"account_id":"`+id.MustNew().String()+`","audience":"billing"}`)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body: %s", rec.Code, rec.Body)
	}
	if code := decodeProblem(t, rec).Code; code != CodeNotFound {
		t.Errorf("code = %q, want %q", code, CodeNotFound)
	}
	if len(provider.minted) != 0 {
		t.Errorf("a refused exchange minted %d token(s); the refusal must come before the signature", len(provider.minted))
	}
}

func TestMintSessionTokenFieldRefusals(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		wantField string
		wantCode  string
	}{
		{
			name:      "no account_id",
			body:      `{"audience":"billing"}`,
			wantField: "account_id",
			wantCode:  codeTokenFieldRequired,
		},
		{
			name:      "an account_id that is not an id",
			body:      `{"account_id":"not-a-uuid","audience":"billing"}`,
			wantField: "account_id",
			wantCode:  codeTokenFieldInvalid,
		},
		{
			name:      "no audience",
			body:      `{"account_id":"` + id.MustNew().String() + `"}`,
			wantField: "audience",
			wantCode:  codeTokenFieldInvalid,
		},
		{
			name:      "an audience that is not a service name",
			body:      `{"account_id":"` + id.MustNew().String() + `","audience":"https://billing.anywaye.com"}`,
			wantField: "audience",
			wantCode:  codeTokenFieldInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newFakeOIDC()
			handler, auth := sessionTokenRouter(t, newFakeTenancy(), provider, testInstant)

			rec := requestAs(t, handler, auth.token, http.MethodPost, "/v1/session/tokens", tt.body)

			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422; body: %s", rec.Code, rec.Body)
			}
			problem := decodeProblem(t, rec)
			if len(problem.Errors) != 1 || problem.Errors[0].Field != tt.wantField || problem.Errors[0].Code != tt.wantCode {
				t.Errorf("field errors = %+v, want one %s/%s", problem.Errors, tt.wantField, tt.wantCode)
			}
			if len(provider.minted) != 0 {
				t.Errorf("a refused body minted %d token(s)", len(provider.minted))
			}
		})
	}
}

func TestMintSessionTokenRefusesAnAPIKey(t *testing.T) {
	provider := newFakeOIDC()
	handler, _ := sessionTokenRouter(t, newFakeTenancy(), provider, testInstant)

	rec := requestAs(t, handler, "anywaye_scoped_token_value", http.MethodPost, "/v1/session/tokens",
		`{"account_id":"`+id.MustNew().String()+`","audience":"billing"}`)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body: %s", rec.Code, rec.Body)
	}
	if len(provider.minted) != 0 {
		t.Errorf("an api key minted %d token(s)", len(provider.minted))
	}
}

func TestMintSessionTokenRefusesWithoutASigner(t *testing.T) {
	provider := newFakeOIDC()
	provider.mintErr = errors.New("the signing key is gone")

	handler, auth := sessionTokenRouter(t, newFakeTenancy(), provider, testInstant)
	rec := requestAs(t, handler, auth.token, http.MethodPost, "/v1/session/tokens",
		`{"account_id":"`+id.MustNew().String()+`","audience":"billing"}`)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body: %s", rec.Code, rec.Body)
	}
}

func TestMintSessionTokenIsAbsentWithoutAProvider(t *testing.T) {
	auth := newFakeAuth()
	handler := New(nil, WithAuth(auth), WithTenancy(newFakeTenancy()))

	rec := requestAs(t, handler, auth.token, http.MethodPost, "/v1/session/tokens",
		`{"account_id":"`+id.MustNew().String()+`","audience":"billing"}`)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body: %s", rec.Code, rec.Body)
	}
}

var _ clock.Clock = clock.System{}

func harnessRunBody(account, audience, runID, scope string) string {
	body := `{"account_id":"` + account + `","audience":"` + audience + `"`
	if runID != "" {
		body += `,"run_id":"` + runID + `"`
	}
	if scope != "" {
		body += `,"scope":"` + scope + `"`
	}
	return body + `}`
}

func TestMintHarnessRunToken(t *testing.T) {
	account := id.MustNew().String()
	now := time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		body      string
		notMember bool
		wantCode  int
		wantField string
		wantErr   string
		wantMint  bool
	}{
		{
			name: "a member asking for a run token", body: harnessRunBody(account, "harness", "run-42", "accounts:read sessions:write"),
			wantCode: http.StatusOK, wantMint: true,
		},
		{
			name: "an account the caller is not in", body: harnessRunBody(account, "harness", "run-42", "accounts:read"),
			notMember: true, wantCode: http.StatusNotFound,
		},
		{
			name: "no account at all", body: `{"audience":"harness","run_id":"run-42","scope":"accounts:read"}`,
			wantCode: http.StatusUnprocessableEntity, wantField: "account_id", wantErr: codeTokenFieldRequired,
		},
		{
			name: "no run id", body: harnessRunBody(account, "harness", "", "accounts:read"),
			wantCode: http.StatusUnprocessableEntity, wantField: "run_id", wantErr: codeTokenFieldRequired,
		},
		{
			name: "no capability", body: harnessRunBody(account, "harness", "run-42", ""),
			wantCode: http.StatusUnprocessableEntity, wantField: "scope", wantErr: codeTokenFieldRequired,
		},
		{
			name: "an unusable run id", body: harnessRunBody(account, "harness", "run 42", "accounts:read"),
			wantCode: http.StatusUnprocessableEntity, wantField: "run_id", wantErr: codeTokenFieldInvalid,
		},
		{
			name: "an unknown capability", body: harnessRunBody(account, "harness", "run-42", "accounts:everything"),
			wantCode: http.StatusUnprocessableEntity, wantField: "scope", wantErr: apikeys.CodeUnsupported,
		},
		{
			name: "an operator capability", body: harnessRunBody(account, "harness", "run-42", "users:disable"),
			wantCode: http.StatusUnprocessableEntity, wantField: "scope", wantErr: apikeys.CodeUnsupported,
		},
		{
			name: "run claims on another audience", body: harnessRunBody(account, "billing", "run-42", "accounts:read"),
			wantCode: http.StatusUnprocessableEntity, wantField: "run_id", wantErr: codeTokenFieldInvalid,
		},
		{
			name: "a capability on another audience", body: harnessRunBody(account, "billing", "", "accounts:read"),
			wantCode: http.StatusUnprocessableEntity, wantField: "scope", wantErr: codeTokenFieldInvalid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenancy := newFakeTenancy()
			if tt.notMember {
				tenancy.getErr = accounts.ErrNotAMember
			}
			provider := newFakeOIDC()
			handler, auth := sessionTokenRouter(t, tenancy, provider, now)

			rec := requestAs(t, handler, auth.token, http.MethodPost, "/v1/session/tokens", tt.body)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.wantCode, rec.Body)
			}

			if !tt.wantMint {
				if len(provider.minted) != 0 {
					t.Fatalf("a refused exchange minted %d token(s); the refusal comes before the signature", len(provider.minted))
				}
				if tt.wantCode == http.StatusUnprocessableEntity {
					problem := decodeProblem(t, rec)
					if len(problem.Errors) != 1 || problem.Errors[0].Field != tt.wantField || problem.Errors[0].Code != tt.wantErr {
						t.Errorf("field errors = %+v, want one %s/%s", problem.Errors, tt.wantField, tt.wantErr)
					}
				}
				return
			}

			var body mintedSessionTokenResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("the body is not the exchange's response: %v\n%s", err, rec.Body)
			}
			if body.Token != "fake-minted-token" {
				t.Errorf("token = %q, want the provider's own", body.Token)
			}
			// A run token is short-lived by construction: no expiry may be
			// requested through this route, so the ceiling is the provider's.
			if body.ExpiresAt.After(now.Add(oidc.AccountTokenTTL)) || !body.ExpiresAt.After(now) {
				t.Errorf("expires_at = %s, want a bounded instant in (%s, %s]", body.ExpiresAt, now, now.Add(oidc.AccountTokenTTL))
			}

			if len(provider.minted) != 1 {
				t.Fatalf("the provider was asked %d times, want 1", len(provider.minted))
			}
			mint := provider.minted[0]
			if mint.subject != auth.user.ID {
				t.Errorf("subject = %s, want the session's user %s", mint.subject, auth.user.ID)
			}
			if mint.accountID.String() != account {
				t.Errorf("account = %s, want the account the body named %s", mint.accountID, account)
			}
			if mint.audience != "harness" {
				t.Errorf("audience = %q, want harness", mint.audience)
			}
			if mint.runID != "run-42" {
				t.Errorf("run_id = %q, want run-42", mint.runID)
			}
			if mint.scope != "accounts:read sessions:write" {
				t.Errorf("scope = %q, want the capability set the body named", mint.scope)
			}
			if !mint.at.Equal(now) {
				t.Errorf("minted at %s, want %s", mint.at, now)
			}
		})
	}
}

func TestMintHarnessRunTokenRefusesAnAPIKey(t *testing.T) {
	provider := newFakeOIDC()
	handler, _ := sessionTokenRouter(t, newFakeTenancy(), provider, testInstant)

	rec := requestAs(t, handler, "anywaye_scoped_token_value", http.MethodPost, "/v1/session/tokens",
		harnessRunBody(id.MustNew().String(), "harness", "run-42", "accounts:read"))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body: %s", rec.Code, rec.Body)
	}
	if len(provider.minted) != 0 {
		t.Errorf("an api key minted %d token(s)", len(provider.minted))
	}
}
