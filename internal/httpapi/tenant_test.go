package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

type fakeTenantResolver struct {
	called []struct{ key, domain string }
	byKey  map[string]tenants.Resolution
	byHost map[string]tenants.Resolution
}

func (f *fakeTenantResolver) ResolveRequest(_ context.Context, _ db.Querier, key, domain string) (tenants.Resolution, error) {
	f.called = append(f.called, struct{ key, domain string }{key, domain})
	if key != "" {
		res, ok := f.byKey[key]
		if !ok {
			return tenants.Resolution{}, tenants.ErrUnknownApplication
		}
		if domain != "" {
			if byDomain, ok := f.byHost[domain]; ok && byDomain.Application.Key != res.Application.Key {
				return tenants.Resolution{}, tenants.ErrApplicationMismatch
			}
		}
		return res, nil
	}
	if domain != "" {
		if res, ok := f.byHost[domain]; ok {
			return res, nil
		}
	}
	return tenants.DefaultResolution(), nil
}

func TestTenantMiddlewareResolvesFromQueryBodyAndDomain(t *testing.T) {
	t.Parallel()

	tenantA := tenants.Tenant{ID: id.MustNew(), Key: "tenant-a"}
	tenantB := tenants.Tenant{ID: id.MustNew(), Key: "tenant-b"}
	resolver := &fakeTenantResolver{
		byKey: map[string]tenants.Resolution{
			"app-a": {Tenant: tenantA, Application: tenants.Application{Key: "app-a", Domain: "a.test"}},
			"app-b": {Tenant: tenantB, Application: tenants.Application{Key: "app-b", Domain: "b.test"}},
		},
		byHost: map[string]tenants.Resolution{
			"b.test": {Tenant: tenantB, Application: tenants.Application{Key: "app-b", Domain: "b.test"}},
		},
	}

	var observed []id.UUID
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed = append(observed, tenants.TenantIDFromContext(r.Context()))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	h := tenantMiddleware(resolver, nil)(inner)

	cases := []struct {
		name   string
		method string
		target string
		origin string
		want   id.UUID
	}{
		{"application query", http.MethodGet, "/v1/me?application=app-a", "", tenantA.ID},
		{"client_id query", http.MethodGet, "/v1/me?client_id=app-b", "", tenantB.ID},
		{"application in body", http.MethodPost, "/v1/session", "", tenantA.ID},
		{"origin domain", http.MethodGet, "/v1/me", "https://b.test", tenantB.ID},
		{"no application falls back to default", http.MethodGet, "/v1/me", "", tenants.DefaultTenantID()},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body string
			if tc.name == "application in body" {
				body = `{"application":"app-a","email":"a@example.com","password":"secret"}`
			}
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(body))
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("request = %d, want 200; body: %s", rec.Code, rec.Body.String())
			}
			if got := observed[i]; got != tc.want {
				t.Errorf("resolved tenant = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestTenantMiddlewareRefusesUnknownApplications(t *testing.T) {
	t.Parallel()

	resolver := &fakeTenantResolver{byKey: map[string]tenants.Resolution{}}
	h := tenantMiddleware(resolver, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the handler ran for an unknown application")
	}))

	for _, target := range []string{
		"/v1/session?application=netflix",
		"/v1/session?client_id=netflix",
		"/v1/session?application=app-a&client_id=app-b",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d, want 400; body: %s", target, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
			t.Errorf("GET %s Content-Type = %q, want application/problem+json", target, got)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != CodeInvalidRequest {
			t.Errorf("GET %s body = %q, want %q problem code", target, rec.Body.String(), CodeInvalidRequest)
		}
	}
}

func TestTenantMiddlewareLeavesAnUnresolvedRequestInTheDefaultTenant(t *testing.T) {
	t.Parallel()

	var got id.UUID
	h := tenantMiddleware(nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = tenants.TenantIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/me", nil))
	if rec.Code != http.StatusOK || got != tenants.DefaultTenantID() {
		t.Errorf("code=%d tenant=%s, want 200 and %s", rec.Code, got, tenants.DefaultTenantID())
	}
}

func TestTenantMiddlewareMapsRefusalsOnOIDCToRFC6749(t *testing.T) {
	t.Parallel()

	resolver := &fakeTenantResolver{}
	h := tenantMiddleware(resolver, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the OIDC handler ran for an unknown application")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oidc/authorize?application=netflix", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /oidc/authorize = %d, want 400", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "invalid_request" {
		t.Errorf("body = %q, want RFC 6749 invalid_request", rec.Body.String())
	}
	if strings.Contains(rec.Header().Get("Content-Type"), "problem+json") {
		t.Errorf("Content-Type = %q, want plain JSON on the /oidc surface", rec.Header().Get("Content-Type"))
	}
}

// A dynamically registered OIDC client_id is 32 random bytes encoded in base64url.
// It is not an applications registry key, and resolving it as one refuses every
// hosted authorization-code flow before the OIDC provider ever sees the request.
const testOIDCClientID = "a-random-public-client-id-of-43-chars-xyz"

func TestOIDCProtocolDoesNotResolveClientIDAsAnApplication(t *testing.T) {
	t.Parallel()

	tenantA := tenants.Tenant{ID: id.MustNew(), Key: "tenant-a"}
	tenantB := tenants.Tenant{ID: id.MustNew(), Key: "tenant-b"}
	resolver := &fakeTenantResolver{
		byKey: map[string]tenants.Resolution{
			"app-a": {Tenant: tenantA, Application: tenants.Application{Key: "app-a", Domain: "a.test"}},
			"app-b": {Tenant: tenantB, Application: tenants.Application{Key: "app-b", Domain: "b.test"}},
		},
		byHost: map[string]tenants.Resolution{
			"a.test":               {Tenant: tenantA, Application: tenants.Application{Key: "app-a", Domain: "a.test"}},
			"dev-auth.anywaye.com": {Tenant: tenantB, Application: tenants.Application{Key: "app-b", Domain: "b.test"}},
		},
	}

	cases := []struct {
		name       string
		method     string
		target     string
		origin     string
		form       url.Values
		wantTenant id.UUID
		wantKey    string
	}{
		{
			name:       "authorize with a random client_id falls back to the default tenant",
			method:     http.MethodGet,
			target:     "/oidc/authorize?client_id=" + testOIDCClientID + "&response_type=code",
			wantTenant: tenants.DefaultTenantID(),
		},
		{
			name:       "authorize resolves Origin when a dynamic client_id is present",
			method:     http.MethodGet,
			target:     "/oidc/authorize?client_id=" + testOIDCClientID + "&response_type=code",
			origin:     "https://dev-auth.anywaye.com",
			wantTenant: tenantB.ID,
		},
		{
			name:       "authorize honours an explicit application alongside client_id",
			method:     http.MethodGet,
			target:     "/oidc/authorize?application=app-a&client_id=" + testOIDCClientID,
			wantTenant: tenantA.ID,
			wantKey:    "app-a",
		},
		{
			name:   "token ignores a dynamic client_id in the form body",
			method: http.MethodPost,
			target: "/oidc/token",
			form: url.Values{
				"grant_type": []string{"authorization_code"},
				"client_id":  []string{testOIDCClientID},
				"code":       []string{"some-code"},
			},
			wantTenant: tenants.DefaultTenantID(),
		},
		{
			name:   "token honours an explicit application in the form body",
			method: http.MethodPost,
			target: "/oidc/token",
			form: url.Values{
				"application": []string{"app-a"},
				"grant_type":  []string{"authorization_code"},
				"client_id":   []string{testOIDCClientID},
			},
			wantTenant: tenantA.ID,
			wantKey:    "app-a",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got id.UUID
			h := tenantMiddleware(resolver, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = tenants.TenantIDFromContext(r.Context())
				writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			}))

			var body string
			if tc.form != nil {
				body = tc.form.Encode()
			}
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(body))
			if tc.form != nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			before := len(resolver.called)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s = %d, want 200; body: %s", tc.method, tc.target, rec.Code, rec.Body.String())
			}
			if got != tc.wantTenant {
				t.Errorf("resolved tenant = %s, want %s", got, tc.wantTenant)
			}
			if len(resolver.called) != before+1 {
				t.Fatalf("resolver called %d times, want 1", len(resolver.called)-before)
			}
			if call := resolver.called[before]; call.key != tc.wantKey {
				t.Errorf("resolver key = %q, want %q", call.key, tc.wantKey)
			}
		})
	}
}

func TestOIDCProtocolStillRefusesUnknownAndMismatchedApplications(t *testing.T) {
	t.Parallel()

	tenantA := tenants.Tenant{ID: id.MustNew(), Key: "tenant-a"}
	resolver := &fakeTenantResolver{
		byKey: map[string]tenants.Resolution{
			"app-a": {Tenant: tenantA, Application: tenants.Application{Key: "app-a", Domain: "a.test"}},
		},
		byHost: map[string]tenants.Resolution{
			"b.test": {Tenant: tenants.Tenant{ID: id.MustNew(), Key: "tenant-b"}, Application: tenants.Application{Key: "app-b", Domain: "b.test"}},
		},
	}
	h := tenantMiddleware(resolver, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the OIDC handler ran for a refused tenant resolution")
	}))

	cases := []struct {
		name   string
		method string
		target string
		origin string
		form   url.Values
	}{
		{
			name:   "unknown application key",
			method: http.MethodGet,
			target: "/oidc/authorize?application=netflix&client_id=" + testOIDCClientID,
		},
		{
			name:   "application key disagreeing with Origin",
			method: http.MethodGet,
			target: "/oidc/authorize?application=app-a&client_id=" + testOIDCClientID,
			origin: "https://b.test",
		},
		{
			name:   "conflicting application keys in query and body",
			method: http.MethodPost,
			target: "/oidc/token?application=app-a",
			form: url.Values{
				"application": []string{"netflix"},
				"client_id":   []string{testOIDCClientID},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body string
			if tc.form != nil {
				body = tc.form.Encode()
			}
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(body))
			if tc.form != nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s %s = %d, want 400; body: %s", tc.method, tc.target, rec.Code, rec.Body.String())
			}
			var doc map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc["error"] != "invalid_request" {
				t.Errorf("body = %q, want RFC 6749 invalid_request", rec.Body.String())
			}
			if strings.Contains(rec.Header().Get("Content-Type"), "problem+json") {
				t.Errorf("Content-Type = %q, want plain JSON on the /oidc surface", rec.Header().Get("Content-Type"))
			}
		})
	}
}

var _ TenantResolver = (*tenants.Resolver)(nil)
