package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/oauth"
)

func TestTheProjectAliasResolvesTheSameApplicationAsTheApplicationParam(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		key  string
		base string
	}{
		"kawibot": {key: "kawibot", base: "https://kawibot.com"},
		"anywaye": {key: "anywaye", base: "https://www.anywaye.com/"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, param := range []string{"application", "project", "client_id"} {
				social := applicationSocial()
				target := socialLoginPrefix + "/google?" + param + "=" + tc.key +
					"&redirect_base=" + url.QueryEscape(tc.base)
				_, location, state := startSocial(t, social, target)

				wantURI := strings.TrimSuffix(tc.base, "/") + "/v1/auth/oauth/google/callback"
				if got := location.Query().Get("redirect_uri"); got != wantURI {
					t.Errorf("%s: redirect_uri = %q, want %q", param, got, wantURI)
				}
				app, tenantID, base, ok := oauth.ApplicationStateFromState(state)
				res := social.applications[tc.key]
				if !ok || app != tc.key || tenantID != res.Tenant.ID || base != strings.TrimSuffix(tc.base, "/") {
					t.Errorf("%s: state carries app=%q tenant=%s base=%q ok=%v, want %q / %s / %q / true",
						param, app, tenantID, base, ok, tc.key, res.Tenant.ID, strings.TrimSuffix(tc.base, "/"))
				}
			}
		})
	}
}

func TestAProjectWithoutARedirectBaseKeepsTheConfiguredDefault(t *testing.T) {
	t.Parallel()

	social := applicationSocial()
	_, location, state := startSocial(t, social, socialLoginPrefix+"/google?project=kawibot")

	if got, want := location.Query().Get("redirect_uri"), "https://identity.test/v1/auth/oauth/google/callback"; got != want {
		t.Errorf("redirect_uri = %q, want %q. Naming a project without a base does "+
			"not change where the provider sends the browser.", got, want)
	}
	app, tenantID, base, ok := oauth.ApplicationStateFromState(state)
	res := social.applications["kawibot"]
	if !ok || app != "kawibot" || tenantID != res.Tenant.ID || base != "" {
		t.Errorf("the state carries app=%q tenant=%s base=%q ok=%v, want %q / %s / no base / true",
			app, tenantID, base, ok, "kawibot", res.Tenant.ID)
	}
}

func TestTheCallbackUsesTheCookieApplicationAndBaseNotTheQuery(t *testing.T) {
	t.Parallel()

	social := applicationSocial()
	_, location, state := startSocial(t, social, socialLoginPrefix+"/google?project=kawibot&redirect_base="+
		url.QueryEscape("https://kawibot.com"))

	// Both attacker-influenced query values name a DIFFERENT application and a
	// base that is not on kawibot's list at all. Neither may reach the exchange.
	target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(location.Query().Get("state")) +
		"&project=anywaye&redirect_base=" + url.QueryEscape("https://evil.com")
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
	rec := httptest.NewRecorder()
	socialMux(social).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("the callback = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	if len(social.callbackBases) != 1 || social.callbackBases[0] != "https://kawibot.com" {
		t.Errorf("the callback used bases %v, want exactly [https://kawibot.com]. "+
			"The application and base travel in the cookie identity issued, not in the "+
			"callback's query string.", social.callbackBases)
	}
}

func TestAnUnknownProjectIsRefusedWithoutARedirectOrStateCookie(t *testing.T) {
	t.Parallel()

	for name, query := range map[string]string{
		"a name nobody registered":    "project=netflix",
		"an empty name":               "project=",
		"two competing names":         "project=kawibot&project=anywaye",
		"an unknown name with a base": "project=netflix&redirect_base=" + url.QueryEscape("https://kawibot.com"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := applicationSocial()
			target := socialLoginPrefix + "/google?" + query
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s = %d, want 400; body: %s", target, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Location"); got != "" {
				t.Errorf("the refusal carried Location %q", got)
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
				t.Errorf("Content-Type = %q, want application/problem+json", got)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("the refusal body %q is not JSON: %v", rec.Body.String(), err)
			}
			if body["code"] != CodeInvalidRequest {
				t.Errorf("code = %v, want %q", body["code"], CodeInvalidRequest)
			}
			for _, cookie := range rec.Result().Cookies() {
				if cookie.Name == OAuthStateCookieName {
					t.Error("the refusal set a state cookie; nothing was started")
				}
			}
			if len(social.requested) != 1 { // only the provider lookup happened
				t.Errorf("the start reached Lookup %v times. The refusal belongs before "+
					"any provider work.", social.requested)
			}
		})
	}
}

func TestAForgedProjectStateIsStillRefused(t *testing.T) {
	t.Parallel()

	forged, err := oauth.NewStateWithProject("google", "kawibot", "https://evil.com")
	if err != nil {
		t.Fatalf("NewStateWithProject: %v", err)
	}

	for name, tc := range map[string]struct {
		cookie string
		query  string
	}{
		"a different state in the query":  {cookie: forged, query: forged + "x"},
		"a different state in the cookie": {cookie: forged + "x", query: forged},
		"no cookie":                       {cookie: "", query: forged},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := applicationSocial()
			target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(tc.query)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: tc.cookie})
			}
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("the callback = %d, want 400; body: %s", rec.Code, rec.Body.String())
			}
			if len(social.callbackBases) != 0 {
				t.Errorf("the callback reached the use case with bases %v. VerifyState "+
					"must still be byte-for-byte before any exchange happens.", social.callbackBases)
			}
		})
	}
}
