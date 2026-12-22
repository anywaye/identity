package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/tenants"
)

func socialMux(social Social) http.Handler {
	return newMux(nil, options{auth: newFakeAuth(), social: social})
}

func startSocial(t *testing.T, social Social, target string) (*httptest.ResponseRecorder, *url.URL, string) {
	t.Helper()

	rec := httptest.NewRecorder()
	socialMux(social).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("GET %s = %d, want 302; body: %s", target, rec.Code, rec.Body.String())
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parsing Location %q: %v", rec.Header().Get("Location"), err)
	}

	state := ""
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == OAuthStateCookieName {
			state = cookie.Value
		}
	}
	if state == "" {
		t.Fatal("the start response set no state cookie, so there is nothing to carry the base home")
	}
	if state != location.Query().Get("state") {
		t.Fatalf("the state in the cookie (%q) is not the state sent to the provider (%q)", state, location.Query().Get("state"))
	}
	return rec, location, state
}

func TestAnAllowedBaseForTheApplicationIsUsedAndCarriedInTheState(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		requested string
		wantBase  string
	}{
		"kawibot":                 {requested: "https://kawibot.com", wantBase: "https://kawibot.com"},
		"with one trailing slash": {requested: "https://www.kawibot.com/", wantBase: "https://www.kawibot.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := applicationSocial()
			_, location, state := startSocial(t, social,
				socialLoginPrefix+"/google?application=kawibot&redirect_base="+url.QueryEscape(tc.requested))

			wantURI := tc.wantBase + "/v1/auth/oauth/google/callback"
			if got := location.Query().Get("redirect_uri"); got != wantURI {
				t.Errorf("redirect_uri = %q, want %q: the browser started on %s and the provider "+
					"must send the code back to the same origin.", got, wantURI, tc.wantBase)
			}
			_, _, base, ok := oauth.ApplicationStateFromState(state)
			if !ok || base != tc.wantBase {
				t.Errorf("the state carries %q (ok=%v), want %q. The callback reads its base "+
					"out of this cookie, not out of the query string.", base, ok, tc.wantBase)
			}
		})
	}
}

func TestADisallowedBaseIsRefusedWithoutARedirect(t *testing.T) {
	t.Parallel()

	for name, requested := range map[string]string{
		"an arbitrary origin":          "https://evil.com",
		"a path on an allowed origin":  "https://kawibot.com/evil",
		"a query on an allowed origin": "https://kawibot.com/?x=1",
		"an empty value":               "",
		"two competing values":         "https://kawibot.com&redirect_base=https://evil.com",
		"a scheme-relative value":      "//evil.com",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := applicationSocial()
			target := socialLoginPrefix + "/google?application=kawibot&redirect_base=" + url.QueryEscape(requested)
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET with redirect_base=%q = %d, want 400; body: %s", requested, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Location"); got != "" {
				t.Errorf("the refusal carried Location %q. A request with an unallowed base must "+
					"not be sent to the provider at all.", got)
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
		})
	}
}

func TestAnAbsentBaseAndApplicationLeavesTheExistingFlowUnchanged(t *testing.T) {
	t.Parallel()

	social := applicationSocial()
	_, location, state := startSocial(t, social, socialLoginPrefix+"/google")

	if got, want := location.Query().Get("redirect_uri"), "https://identity.test/v1/auth/oauth/google/callback"; got != want {
		t.Errorf("redirect_uri = %q, want %q: a deployment that never sends the new parameter "+
			"must keep the redirect it had before it existed.", got, want)
	}
	application, tenantID, base, ok := oauth.ApplicationStateFromState(state)
	if !ok || application != "" || tenantID != tenants.DefaultTenantID() || base != "" {
		t.Errorf("the default flow's state carries app=%q tenant=%s base=%q ok=%v, want the default tenant and no app or base",
			application, tenantID, base, ok)
	}
}

func TestTheCallbackExchangesOnTheBaseFromTheCookieNotTheQuery(t *testing.T) {
	t.Parallel()

	social := applicationSocial()
	social.callbackResult = auth.LoginResult{Token: "session-token", ExpiresAt: time.Now().Add(time.Hour)}
	_, location, state := startSocial(t, social,
		socialLoginPrefix+"/google?application=kawibot&redirect_base="+url.QueryEscape("https://kawibot.com"))

	target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(location.Query().Get("state")) +
		"&redirect_base=" + url.QueryEscape("https://evil.com")
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
	rec := httptest.NewRecorder()
	socialMux(social).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("the callback = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	if len(social.callbackBases) != 1 || social.callbackBases[0] != "https://kawibot.com" {
		t.Fatalf("the callback used bases %v, want exactly [https://kawibot.com]. A value from "+
			"the callback's query string is attacker-influenced; the base must travel in the "+
			"cookie identity itself issued.", social.callbackBases)
	}
}

func TestAForgedStateIsStillRefused(t *testing.T) {
	t.Parallel()

	forged, err := oauth.NewStateWithApplication("google", "kawibot", applicationSocial().applications["kawibot"].Tenant.ID,
		"https://evil.com")
	if err != nil {
		t.Fatalf("NewStateWithApplication: %v", err)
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
				t.Errorf("the callback reached the use case with bases %v. State verification "+
					"must still be byte-for-byte before any exchange happens.", social.callbackBases)
			}
		})
	}
}

func TestACallbackWhoseBaseIsNoLongerAllowedIsRefused(t *testing.T) {
	t.Parallel()

	social := applicationSocial()
	_, location, state := startSocial(t, social,
		socialLoginPrefix+"/google?application=kawibot&redirect_base="+url.QueryEscape("https://kawibot.com"))
	changed := social.applications["kawibot"]
	changed.Application.AllowedRedirectBases = []string{"https://identity.test"}
	social.applications["kawibot"] = changed

	target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(location.Query().Get("state"))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
	rec := httptest.NewRecorder()
	socialMux(social).ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("the callback = %d, want 400; body: %s", rec.Code, rec.Body.String())
	}
	if len(social.callbackBases) != 0 {
		t.Errorf("the callback reached the use case with bases %v. The base in the cookie is "+
			"issued by this service, but it is still untrusted text once it comes back.", social.callbackBases)
	}
}
