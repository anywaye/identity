package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/oidc"
)

type fakeOriginSource struct {
	origins []string
	err     error
	calls   int
}

func (f *fakeOriginSource) AllowedOrigins(context.Context) ([]string, error) {
	f.calls++
	return f.origins, f.err
}

func corsFixture() (*fakeOriginSource, http.Handler, *bool) {
	source := &fakeOriginSource{origins: []string{"https://app.example.com", "http://127.0.0.1:3000"}}
	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	return source, corsMiddleware(source, inner), &reached
}

func TestTheCORSSurfaceIsExactlyTheProtocolEndpoints(t *testing.T) {
	t.Parallel()

	want := []string{
		oidc.PathToken,
		oidc.PathUserinfo,
		oidc.PathDiscovery,
		oidc.PathOAuthAuthorizationServer,
		oidc.PathJWKS,
	}
	got := make([]string, 0, len(protocolCORSMethods))
	for path := range protocolCORSMethods {
		got = append(got, path)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the CORS surface = %q, want exactly %q", got, want)
	}
	for _, path := range []string{oidc.PathAuthorize, oidc.PathLogin, "/v1/session", "/v1/me"} {
		if _, present := protocolCORSMethods[path]; present {
			t.Errorf("%s grants CORS; it is a credential or login route", path)
		}
	}
}

func TestCORSEchoesOnlyRegisteredOriginsOnProtocolEndpoints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		path        string
		origin      string
		wantAllowed string
	}{
		{name: "token", path: "/oidc/token", origin: "https://app.example.com", wantAllowed: "https://app.example.com"},
		{name: "userinfo", path: "/oidc/userinfo", origin: "http://127.0.0.1:3000", wantAllowed: "http://127.0.0.1:3000"},
		{name: "discovery", path: "/.well-known/openid-configuration", origin: "https://app.example.com", wantAllowed: "https://app.example.com"},
		{name: "authorization server metadata", path: "/.well-known/oauth-authorization-server", origin: "https://app.example.com", wantAllowed: "https://app.example.com"},
		{name: "jwks", path: "/.well-known/jwks.json", origin: "https://app.example.com", wantAllowed: "https://app.example.com"},

		{name: "a suffix is not the origin", path: "/oidc/token", origin: "https://app.example.com.evil.com"},
		{name: "a path is not the origin", path: "/oidc/token", origin: "https://app.example.com/cb"},
		{name: "a trailing slash is not the origin", path: "/oidc/token", origin: "https://app.example.com/"},
		{name: "no origin at all", path: "/oidc/token", origin: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, handler, reached := corsFixture()
			req := httptest.NewRequest(http.MethodPost, tt.path, nil)
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if !*reached {
				t.Error("a non-preflight request did not reach the handler")
			}
			got := rec.Header().Get("Access-Control-Allow-Origin")
			if got != tt.wantAllowed {
				t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, tt.wantAllowed)
			}
			if tt.wantAllowed == "" {
				for _, header := range []string{"Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Access-Control-Max-Age"} {
					if value := rec.Header().Get(header); value != "" {
						t.Errorf("%s = %q on a refused origin, want no CORS grant", header, value)
					}
				}
				return
			}
			if got == "*" {
				t.Error("the origin was reflected as a wildcard")
			}
			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
				t.Errorf("Access-Control-Allow-Credentials = %q, want it absent", got)
			}
			if got := rec.Header().Get("Vary"); !strings.Contains(got, "Origin") {
				t.Errorf("Vary = %q, want it to include Origin", got)
			}
		})
	}
}

func TestCORSPreflightIsAnsweredWithoutASession(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		path       string
		wantMethod string
		wantOther  string
	}{
		{name: "token", path: "/oidc/token", wantMethod: "POST", wantOther: "OPTIONS"},
		{name: "userinfo", path: "/oidc/userinfo", wantMethod: "GET", wantOther: "POST"},
		{name: "discovery", path: "/.well-known/openid-configuration", wantMethod: "GET", wantOther: "OPTIONS"},
		{name: "jwks", path: "/.well-known/jwks.json", wantMethod: "GET", wantOther: "OPTIONS"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, handler, reached := corsFixture()
			req := httptest.NewRequest(http.MethodOptions, tt.path, nil)
			req.Header.Set("Origin", "https://app.example.com")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if *reached {
				t.Error("the preflight reached the handler; it must be answered before authentication")
			}
			if rec.Code < 200 || rec.Code >= 300 {
				t.Errorf("OPTIONS = %d, want a 2xx; body: %s", rec.Code, rec.Body)
			}
			if rec.Body.Len() != 0 {
				t.Errorf("the preflight carried a body: %s", rec.Body)
			}
			methods := rec.Header().Get("Access-Control-Allow-Methods")
			for _, want := range []string{tt.wantMethod, tt.wantOther} {
				if !strings.Contains(methods, want) {
					t.Errorf("Access-Control-Allow-Methods = %q, want %q", methods, want)
				}
			}
			headers := rec.Header().Get("Access-Control-Allow-Headers")
			for _, want := range []string{"content-type", "authorization"} {
				if !strings.Contains(strings.ToLower(headers), want) {
					t.Errorf("Access-Control-Allow-Headers = %q, want %q", headers, want)
				}
			}
			if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
				t.Errorf("Access-Control-Allow-Origin = %q, want the exact origin", rec.Header().Get("Access-Control-Allow-Origin"))
			}
		})
	}
}

func TestCORSPreflightFromAnUnregisteredOriginGetsNoGrant(t *testing.T) {
	t.Parallel()

	_, handler, reached := corsFixture()
	req := httptest.NewRequest(http.MethodOptions, "/oidc/token", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if *reached {
		t.Error("a refused preflight reached the inner handler")
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Access-Control-Allow-Origin = %q, want none", got)
	}
	for _, header := range []string{"Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Access-Control-Allow-Credentials"} {
		if value := rec.Header().Get(header); value != "" {
			t.Errorf("%s = %q on a refused preflight, want no grant", header, value)
		}
	}
}

func TestNoCORSOnCredentialSessionOrLoginRoutes(t *testing.T) {
	t.Parallel()

	paths := []string{
		"/v1/session",
		"/v1/me",
		"/oidc/authorize",
		"/oidc/login/a-request-id",
		"/v1/accounts/ab000000-0000-0000-0000-000000000001/oidc-clients",
	}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			_, handler, reached := corsFixture()
			req := httptest.NewRequest(http.MethodPost, path, nil)
			req.Header.Set("Origin", "https://app.example.com")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if !*reached {
				t.Fatal("the route did not reach the inner handler")
			}
			for _, header := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Access-Control-Allow-Credentials", "Vary"} {
				if value := rec.Header().Get(header); value != "" {
					t.Errorf("%s = %q on %s, want no CORS header", header, value, path)
				}
			}
		})
	}
}

type corsLeakingOIDC struct{ *fakeOIDC }

func (c corsLeakingOIDC) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"a-token"}`))
	})
}

func TestDelegatedOIDCResponseDropsTheLibrarysCORS(t *testing.T) {
	t.Parallel()

	handler := New(nil, WithAuth(newFakeAuth()), WithOIDC(corsLeakingOIDC{newFakeOIDC()}))
	req := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader("grant_type=authorization_code"))
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("the library's wildcard CORS reached the client: %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("the library's credentialed CORS reached the client: %q", got)
	}
	if got := rec.Body.String(); got != `{"access_token":"a-token"}` {
		t.Errorf("stripping CORS changed the body: %q", got)
	}
}

func TestCORSSourceFailureFailsClosed(t *testing.T) {
	t.Parallel()

	source := &fakeOriginSource{err: errors.New("database is down")}
	reached := false
	handler := corsMiddleware(source, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/oidc/token", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !reached {
		t.Error("an origin-source failure took the token endpoint down with it")
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("a failed origin lookup still granted CORS: %q", got)
	}
}
