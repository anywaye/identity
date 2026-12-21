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
)

func projectSocial() *fakeSocial {
	social := newFakeSocial()
	social.projects = map[string][]string{
		"kawibot": {"https://kawibot.com"},
		"anywaye": {"https://anywaye.com", "https://www.anywaye.com"},
	}
	social.callbackResult = auth.LoginResult{Token: "session-token", ExpiresAt: time.Now().Add(time.Hour)}
	return social
}

func TestAKnownProjectSelectsOnlyItsOwnOrigins(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		project string
		base    string
	}{
		"kawibot": {project: "kawibot", base: "https://kawibot.com"},
		"anywaye": {project: "anywaye", base: "https://www.anywaye.com/"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := projectSocial()
			target := socialLoginPrefix + "/google?project=" + tc.project +
				"&redirect_base=" + url.QueryEscape(tc.base)
			_, location, state := startSocial(t, social, target)

			wantURI := strings.TrimSuffix(tc.base, "/") + "/v1/auth/oauth/google/callback"
			if got := location.Query().Get("redirect_uri"); got != wantURI {
				t.Errorf("redirect_uri = %q, want %q. A named project selects its own "+
					"origin, not the deployment's global base.", got, wantURI)
			}
			project, base, ok := oauth.ProjectBaseFromState(state)
			if !ok || project != tc.project || base != strings.TrimSuffix(tc.base, "/") {
				t.Errorf("the state carries project=%q base=%q ok=%v, want %q / %q / true. "+
					"The callback reads both from this cookie.", project, base, ok,
					tc.project, strings.TrimSuffix(tc.base, "/"))
			}
		})
	}
}

func TestAKnownProjectRefusesAnOriginThatIsOnlyOnTheGlobalList(t *testing.T) {
	t.Parallel()

	// https://anywaye.com is on the GLOBAL allow-list but not on kawibot's.
	// If the handler consults the global list after naming a project this
	// request would be redirected to the wrong product's origin.
	social := projectSocial()
	target := socialLoginPrefix + "/google?project=kawibot&redirect_base=" +
		url.QueryEscape("https://anywaye.com")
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

			social := projectSocial()
			target := socialLoginPrefix + "/google?" + query
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s = %d, want 400; body: %s", target, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Location"); got != "" {
				t.Errorf("the refusal carried Location %q. An unknown project must not be "+
					"sent to the provider at all.", got)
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
					t.Error("the refusal set a state cookie; nothing was started, so there " +
						"is nothing for a callback to consume")
				}
			}
			if len(social.requested) != 1 { // only the provider lookup happened
				t.Errorf("the start reached Lookup %v times. The refusal belongs before "+
					"any provider work.", social.requested)
			}
		})
	}
}

func TestAnAbsentProjectKeepsTheGlobalAllowListByteForByte(t *testing.T) {
	t.Parallel()

	social := projectSocial()
	_, location, state := startSocial(t, social, socialLoginPrefix+"/google?redirect_base="+
		url.QueryEscape("https://kawibot.com"))

	if got, want := location.Query().Get("redirect_uri"), "https://kawibot.com/v1/auth/oauth/google/callback"; got != want {
		t.Errorf("redirect_uri = %q, want %q. A request that never names a project "+
			"must use the global list exactly as before.", got, want)
	}
	project, base, ok := oauth.ProjectBaseFromState(state)
	if !ok || project != "" || base != "https://kawibot.com" {
		t.Errorf("the state carries project=%q base=%q ok=%v, want no project and base "+
			"%q. The no-project state shape is unchanged.", project, base, ok, "https://kawibot.com")
	}
}

func TestAProjectWithoutARedirectBaseKeepsTheConfiguredDefault(t *testing.T) {
	t.Parallel()

	social := projectSocial()
	_, location, state := startSocial(t, social, socialLoginPrefix+"/google?project=kawibot")

	if got, want := location.Query().Get("redirect_uri"), "https://identity.test/v1/auth/oauth/google/callback"; got != want {
		t.Errorf("redirect_uri = %q, want %q. Naming a project without a base does "+
			"not change where the provider sends the browser.", got, want)
	}
	project, base, ok := oauth.ProjectBaseFromState(state)
	if !ok || project != "kawibot" || base != "" {
		t.Errorf("the state carries project=%q base=%q ok=%v, want %q and no base. "+
			"The project is still checked at the callback.", project, base, ok, "kawibot")
	}
}

func TestTheCallbackUsesTheCookieProjectAndBaseNotTheQuery(t *testing.T) {
	t.Parallel()

	social := projectSocial()
	_, location, state := startSocial(t, social, socialLoginPrefix+"/google?project=kawibot&redirect_base="+
		url.QueryEscape("https://kawibot.com"))

	// Both attacker-influenced query values name a DIFFERENT project and a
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
			"The project and base travel in the cookie identity issued, not in the "+
			"callback's query string.", social.callbackBases)
	}
}

func TestTheCallbackRefusesABaseNoLongerAllowedForItsProject(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*fakeSocial){
		"the project was removed": func(s *fakeSocial) { delete(s.projects, "kawibot") },
		"the base was removed": func(s *fakeSocial) {
			s.projects["kawibot"] = []string{"https://identity.test"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			social := projectSocial()
			_, location, state := startSocial(t, social, socialLoginPrefix+"/google?project=kawibot&redirect_base="+
				url.QueryEscape("https://kawibot.com"))
			change(social)

			target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(location.Query().Get("state"))
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
			req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("the callback = %d, want 400; body: %s", rec.Code, rec.Body.String())
			}
			if len(social.callbackBases) != 0 {
				t.Errorf("the callback reached the use case with bases %v. A project "+
					"or base that is no longer allowed must be checked again at the "+
					"callback, after the state has verified.", social.callbackBases)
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

			social := projectSocial()
			target := socialLoginPrefix + "/google/callback?code=real&state=" + url.QueryEscape(tc.query)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: tc.cookie})
			}
			rec := httptest.NewRecorder()
			socialMux(social).ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("the callback = %d, want 400; body: %s", rec.Code, rec.Body.String())
			}
			if len(social.callbackBases) != 0 {
				t.Errorf("the callback reached the use case with bases %v. VerifyState "+
					"must still be byte-for-byte before any exchange happens.", social.callbackBases)
			}
		})
	}
}

func TestTheRealRegistryServesProjectOriginsAsACopy(t *testing.T) {
	t.Parallel()

	provider := oauth.Google()
	provider.ClientID = "id"
	provider.ClientSecret = "secret"
	projects := map[string][]string{"kawibot": {"https://kawibot.com"}}

	registry, err := oauth.NewRegistryWithProjectBases(
		"https://identity.test", []string{"https://identity.test"}, projects, provider)
	if err != nil {
		t.Fatalf("NewRegistryWithProjectBases: %v", err)
	}
	service := auth.NewSocialService(nil, wiringRegistry{real: registry},
		wiringExchanger{}, wiringAccounts{}, wiringSealer{})
	social := NewSocial(registry, service)
	if social == nil {
		t.Fatal("NewSocial returned nil; the real wiring must mount the surface")
	}

	bases, known := social.ProjectRedirectBases("kawibot")
	if !known || len(bases) != 1 || bases[0] != "https://kawibot.com" {
		t.Fatalf("ProjectRedirectBases(kawibot) = %v, %v, want [https://kawibot.com], true", bases, known)
	}
	bases[0] = "https://evil.com"
	again, _ := social.ProjectRedirectBases("kawibot")
	if again[0] != "https://kawibot.com" {
		t.Errorf("mutating the returned slice changed the registry to %v. A caller "+
			"must not be able to widen a project's origins after construction.", again)
	}
	if _, known := social.ProjectRedirectBases("netflix"); known {
		t.Error("an unregistered project was reported as known")
	}
}
