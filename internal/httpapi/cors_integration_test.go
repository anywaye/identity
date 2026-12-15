package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/oidc"
)

func (f *oidcFixture) withOrigin(t *testing.T, method, path, origin string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(""))
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestRegisteredOriginGetsCORSOnProtocolEndpointsOnly(t *testing.T) {
	t.Parallel()

	f, client := registerPublicFixture(t)
	_ = client
	const allowed = "http://127.0.0.1:3000"

	for _, path := range []string{
		oidc.PathDiscovery,
		oidc.PathOAuthAuthorizationServer,
		oidc.PathJWKS,
		oidc.PathToken,
		oidc.PathUserinfo,
	} {
		t.Run(path, func(t *testing.T) {
			rec := f.withOrigin(t, http.MethodPost, path, allowed)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != allowed {
				t.Errorf("Access-Control-Allow-Origin = %q, want %q; body: %s", got, allowed, rec.Body)
			}
			if strings.Contains(rec.Header().Get("Access-Control-Allow-Origin"), "*") {
				t.Error("the origin was reflected as a wildcard")
			}
			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
				t.Errorf("Access-Control-Allow-Credentials = %q, want absent", got)
			}
			if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
				t.Error("Vary does not include Origin")
			}
		})
	}

	for _, path := range []string{"/v1/session", "/v1/me", oidc.PathAuthorize, oidc.PathLogin + "/a-request-id"} {
		t.Run("no CORS on "+path, func(t *testing.T) {
			rec := f.withOrigin(t, http.MethodPost, path, allowed)
			for _, header := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Vary"} {
				if value := rec.Header().Get(header); value != "" {
					t.Errorf("%s = %q on %s, want no CORS header", header, value, path)
				}
			}
		})
	}
}

func TestUnregisteredOriginGetsNoCORSInTheRealRouter(t *testing.T) {
	t.Parallel()

	f, _ := registerPublicFixture(t)
	for _, origin := range []string{"https://evil.example.com", "http://127.0.0.1:3000/cb", "http://127.0.0.1:3001"} {
		t.Run(origin, func(t *testing.T) {
			rec := f.withOrigin(t, http.MethodGet, oidc.PathDiscovery, origin)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("Access-Control-Allow-Origin = %q, want none", got)
			}
		})
	}
}

func TestPreflightIsAnsweredWithoutASessionAndForARegisteredOriginOnly(t *testing.T) {
	t.Parallel()

	f, _ := registerPublicFixture(t)
	rec := f.withOrigin(t, http.MethodOptions, oidc.PathToken, "http://127.0.0.1:3000")
	if rec.Code != http.StatusNoContent {
		t.Errorf("preflight = %d, want 204; body: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://127.0.0.1:3000" {
		t.Errorf("Access-Control-Allow-Origin = %q, want the registered origin", got)
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Allow-Methods"), "POST") {
		t.Errorf("Access-Control-Allow-Methods = %q, want POST", rec.Header().Get("Access-Control-Allow-Methods"))
	}

	refused := f.withOrigin(t, http.MethodOptions, oidc.PathToken, "https://evil.example.com")
	if got := refused.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("a refused preflight granted CORS: %q", got)
	}
}

func TestRevokingAClientRemovesItsOrigin(t *testing.T) {
	t.Parallel()

	f, _ := registerPublicFixture(t)
	body := fmt.Sprintf(`{"name":"Second","redirect_uris":[%q],"grant_types":["authorization_code"],`+
		`"scopes":["openid"],"token_endpoint_auth_method":"none","allowed_origins":["https://second.example.com"]}`, oidcTestRedirect)
	rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients", body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("registering the second client = %d, want 201: %s", rec.Code, rec.Body)
	}

	allowed := f.withOrigin(t, http.MethodGet, oidc.PathDiscovery, "https://second.example.com")
	if got := allowed.Header().Get("Access-Control-Allow-Origin"); got != "https://second.example.com" {
		t.Fatalf("Access-Control-Allow-Origin = %q before revocation, want the registered origin", got)
	}

	client := registered{ID: rec.JSON["id"].(string)}
	f.revoke(t, client)

	refused := f.withOrigin(t, http.MethodGet, oidc.PathDiscovery, "https://second.example.com")
	if got := refused.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("a revoked client's origin still gets CORS: %q", got)
	}
}
