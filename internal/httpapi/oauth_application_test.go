package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

func applicationSocial() *fakeSocial {
	tenantA := tenants.Tenant{ID: id.MustNew(), Key: "anywaye"}
	tenantB := tenants.Tenant{ID: id.MustNew(), Key: "kawibot"}
	social := newFakeSocial()
	social.applications = map[string]tenants.Resolution{
		"anywaye": {Tenant: tenantA, Application: tenants.Application{
			Key: "anywaye", TenantID: tenantA.ID, Domain: "anywaye.com",
			AllowedRedirectBases: []string{"https://anywaye.com", "https://www.anywaye.com"},
		}},
		"kawibot": {Tenant: tenantB, Application: tenants.Application{
			Key: "kawibot", TenantID: tenantB.ID, Domain: "kawibot.com",
			AllowedRedirectBases: []string{"https://kawibot.com", "https://www.kawibot.com"},
		}},
	}
	social.callbackResult = auth.LoginResult{Token: "session-token", ExpiresAt: time.Now().Add(time.Hour)}
	return social
}

func TestSocialStartResolvesTheApplicationAndValidatesOnlyItsRedirectBases(t *testing.T) {
	t.Parallel()

	for name, keyParam := range map[string]string{
		"application": "application=kawibot",
		"project alias": "project=kawibot",
		"client_id alias": "client_id=kawibot",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := applicationSocial()
			target := socialLoginPrefix + "/google?" + keyParam + "&redirect_base=" +
				url.QueryEscape("https://kawibot.com")
			_, location, state := startSocial(t, social, target)

			if got, want := location.Query().Get("redirect_uri"), "https://kawibot.com/v1/auth/oauth/google/callback"; got != want {
				t.Errorf("redirect_uri = %q, want %q", got, want)
			}
			app, tenantID, base, ok := oauth.ApplicationStateFromState(state)
			res := social.applications["kawibot"]
			if !ok || app != "kawibot" || tenantID != res.Tenant.ID || base != "https://kawibot.com" {
				t.Errorf("state carries app=%q tenant=%s base=%q ok=%v; want kawibot, %s, https://kawibot.com, true",
					app, tenantID, base, ok, res.Tenant.ID)
			}
		})
	}
}

func TestSocialStartRefusesAnotherApplicationsBase(t *testing.T) {
	t.Parallel()

	social := applicationSocial()
	target := socialLoginPrefix + "/google?application=kawibot&redirect_base=" +
		url.QueryEscape("https://anywaye.com")
	rec := httptest.NewRecorder()
	socialMux(social).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET %s = %d, want 400; body: %s", target, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "" {
		t.Errorf("the refusal carried Location %q", got)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == OAuthStateCookieName {
			t.Error("the refusal set a state cookie")
		}
	}
}

func TestSocialStartRefusesAnUnknownApplicationAndAnUnscopedBase(t *testing.T) {
	t.Parallel()

	for name, query := range map[string]string{
		"unknown application":            "application=netflix",
		"unknown project alias":          "project=netflix",
		"two competing applications":     "application=kawibot&application=anywaye",
		"a base with no application":     "redirect_base=" + url.QueryEscape("https://kawibot.com"),
		"unknown app with allowed base":  "application=netflix&redirect_base=" + url.QueryEscape("https://kawibot.com"),
		"a base only on the env list":    "application=kawibot&redirect_base=" + url.QueryEscape("https://identity.test"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := applicationSocial()
			target := socialLoginPrefix + "/google?" + query
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("GET %s = %d, want 400; body: %s", target, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Location"); got != "" {
				t.Errorf("GET %s carried Location %q", target, got)
			}
		})
	}
}

func TestSocialCallbackReResolvesTheApplicationTenantAndBase(t *testing.T) {
	t.Parallel()

	social := applicationSocial()
	_, location, state := startSocial(t, social, socialLoginPrefix+"/google?application=kawibot&redirect_base="+
		url.QueryEscape("https://kawibot.com"))

	target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(location.Query().Get("state")) +
		"&application=anywaye&redirect_base=" + url.QueryEscape("https://evil.com")
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
	rec := httptest.NewRecorder()
	socialMux(social).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("callback = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	if len(social.callbackBases) != 1 || social.callbackBases[0] != "https://kawibot.com" {
		t.Errorf("callback bases = %v, want [https://kawibot.com]", social.callbackBases)
	}
	wantTenant := social.applications["kawibot"].Tenant.ID
	if len(social.callbackTenants) != 1 || social.callbackTenants[0] != wantTenant {
		t.Errorf("callback tenants = %v, want [%s]", social.callbackTenants, wantTenant)
	}
}

func TestSocialCallbackRefusesAnApplicationOrBaseNoLongerAllowed(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*fakeSocial){
		"the application was removed": func(s *fakeSocial) { delete(s.applications, "kawibot") },
		"the base was removed": func(s *fakeSocial) {
			changed := s.applications["kawibot"]
			changed.Application.AllowedRedirectBases = []string{"https://www.kawibot.com"}
			s.applications["kawibot"] = changed
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := applicationSocial()
			_, location, state := startSocial(t, social, socialLoginPrefix+"/google?application=kawibot&redirect_base="+
				url.QueryEscape("https://kawibot.com"))
			change(social)

			target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(location.Query().Get("state"))
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
			req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("callback = %d, want 400; body: %s", rec.Code, rec.Body.String())
			}
			if len(social.callbackBases) != 0 {
				t.Errorf("the callback reached the use case with bases %v", social.callbackBases)
			}
		})
	}
}

func TestTheRealSocialWiringIgnoresDeprecatedEnvAllowLists(t *testing.T) {
	t.Parallel()

	provider := oauth.Google()
	provider.ClientID = "id"
	provider.ClientSecret = "secret"
	// Even with an env project registry present, the social wiring resolves
	// applications from tenants.Resolver and never reads these maps.
	registry, err := oauth.NewRegistryWithProjectBases(
		"https://identity.test", []string{"https://identity.test"},
		map[string][]string{"kawibot": {"https://evil.example"}}, provider)
	if err != nil {
		t.Fatalf("NewRegistryWithProjectBases: %v", err)
	}
	service := auth.NewSocialService(nil, wiringRegistry{real: registry},
		wiringExchanger{}, wiringAccounts{}, wiringSealer{})
	social := NewSocial(registry, service, nil)
	if social == nil {
		t.Fatal("NewSocial returned nil; the real wiring must mount the surface")
	}
	if _, err := social.ResolveApplication(context.Background(), "netflix"); err == nil {
		t.Error("a nil resolver reported an application as known")
	}
	if got := strings.TrimSpace(social.RedirectBase()); got != "https://identity.test" {
		t.Errorf("RedirectBase = %q, want the configured public base", got)
	}
}
