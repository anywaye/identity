package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/users"
)

// sessionOnlyAuth rejects an empty token where the ordinary fake accepts any
// string. A test of "no valid session" is worthless if the double authenticates
// an absent credential.
type sessionOnlyAuth struct{ *fakeAuth }

func (a sessionOnlyAuth) Authenticate(ctx context.Context, token string) (users.User, error) {
	if token == "" {
		return users.User{}, auth.ErrUnauthenticated
	}
	return a.fakeAuth.Authenticate(ctx, token)
}

type recordingSocial struct {
	*fakeSocial
	inputs []auth.SocialCallbackInput
	result auth.LoginResult
}

func (s *recordingSocial) Callback(_ context.Context, in auth.SocialCallbackInput) (auth.LoginResult, error) {
	s.inputs = append(s.inputs, in)
	return s.result, nil
}

func linkHandler(a Auth, social Social) http.Handler {
	return New(nil, WithAuth(a), WithSocial(social))
}

func TestTheLinkCookieIsSetOnlyForASignedInStart(t *testing.T) {
	t.Parallel()

	session := newFakeAuth()
	social := &recordingSocial{fakeSocial: newFakeSocial()}

	for name, present := range map[string]bool{
		"a bearer session token": true,
		"no credential":          false,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
				socialLoginPrefix+"/"+oauth.ProviderGoogle, nil)
			if present {
				req.Header.Set("Authorization", "Bearer "+session.token)
			}
			rec := httptest.NewRecorder()
			linkHandler(sessionOnlyAuth{session}, social).ServeHTTP(rec, req)

			if rec.Code != http.StatusFound {
				t.Fatalf("social start = %d, want 302\nbody: %s", rec.Code, rec.Body)
			}
			cookie := cookieNamed(rec, OAuthLinkCookieName)
			if present && cookie == nil {
				t.Fatalf("a signed-in start set no %s. The BFF forwards the session on this leg, "+
					"and without the cookie the callback cannot know the flow is a link, "+
					"so it would sign somebody in as the provider's user instead.", OAuthLinkCookieName)
			}
			if !present && cookie != nil {
				t.Errorf("an anonymous start set %s=%q. A browser with no session must not "+
					"carry a marker that asks the callback to bind a provider to a user.",
					OAuthLinkCookieName, cookie.Value)
			}
			if present {
				if cookie.Value != oauthLinkCookieValue {
					t.Errorf("%s = %q, want %q", OAuthLinkCookieName, cookie.Value, oauthLinkCookieValue)
				}
				if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
					t.Errorf("%s attributes = secure:%v httponly:%v samesite:%v path:%q, want the "+
						"__Host- prefix's secure/httponly/lax and a root path", OAuthLinkCookieName,
						cookie.Secure, cookie.HttpOnly, cookie.SameSite, cookie.Path)
				}
			}
		})
	}
}

func TestACallbackWithTheLinkCookieBindsTheProviderToTheSessionUser(t *testing.T) {
	t.Parallel()

	session := newFakeAuth()
	// The provider reports an address that is NOT the signed-in user's. Linking
	// must never compare the two: the caller already proved who they are with the
	// session, and the provider identity is keyed by provider_uid alone.
	providerEmail := "a-different-person@example.com"
	social := &recordingSocial{
		fakeSocial: newFakeSocial(),
		result: auth.LoginResult{
			User: auth.RegisteredUser{ID: session.user.ID, Email: providerEmail},
		},
	}

	state, err := oauth.NewState(oauth.ProviderGoogle)
	if err != nil {
		t.Fatalf("minting the state: %v", err)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		socialLoginPrefix+"/"+oauth.ProviderGoogle+"/callback?code=real&state="+state, nil)
	req.Header.Set("Authorization", "Bearer "+session.token)
	req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
	req.AddCookie(&http.Cookie{Name: OAuthLinkCookieName, Value: oauthLinkCookieValue})

	rec := httptest.NewRecorder()
	linkHandler(sessionOnlyAuth{session}, social).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("link callback = %d, want 200\nbody: %s", rec.Code, rec.Body)
	}
	if got := rec.Body.String(); got != "{\"linked_provider\":\"google\"}\n" {
		t.Errorf("body = %q, want exactly the linked_provider shape. A token here would mean "+
			"the callback minted a second session on top of the one that was already signed in.", got)
	}
	for _, leak := range []string{"token", "email", providerEmail, "provider_uid"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), strings.ToLower(leak)) {
			t.Errorf("the link response leaks %q: %s", leak, rec.Body)
		}
	}
	if c := cookieNamed(rec, SessionCookieName); c != nil {
		t.Errorf("the link callback minted a %s cookie. Linking an already signed-in user must "+
			"not issue a new session; it answered the flow it was started for.", SessionCookieName)
	}

	if len(social.inputs) != 1 {
		t.Fatalf("the use case was called %d time(s), want 1", len(social.inputs))
	}
	in := social.inputs[0]
	if in.Provider != oauth.ProviderGoogle {
		t.Errorf("LinkTo input provider = %q, want %q", in.Provider, oauth.ProviderGoogle)
	}
	if in.LinkTo.ID != session.user.ID {
		t.Errorf("LinkTo = %s, want the session user %s. The provider is linked to whoever the "+
			"session resolves to, not to the address the provider reported.", in.LinkTo.ID, session.user.ID)
	}
	if in.LinkTo.Email != session.user.Email {
		t.Errorf("the use case was handed the provider's address %q instead of the session's %q as "+
			"the link owner", in.LinkTo.Email, session.user.Email)
	}

	for _, name := range []string{OAuthStateCookieName, OAuthLinkCookieName} {
		c := cookieNamed(rec, name)
		if c == nil || c.MaxAge >= 0 {
			t.Errorf("the callback did not expire %s. A link cookie left alive lets one captured "+
				"callback be replayed against a later session.", name)
		}
	}
}

func TestALinkCookieWithoutAValidSessionIsRefused(t *testing.T) {
	t.Parallel()

	for name, credential := range map[string]func(*http.Request){
		"no credential at all": func(*http.Request) {},
		"an unusable session token": func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer an-expired-session")
		},
	} {
		t.Run(name, func(t *testing.T) {
			session := newFakeAuth()
			session.authErr = auth.ErrUnauthenticated
			social := &recordingSocial{fakeSocial: newFakeSocial()}

			state, err := oauth.NewState(oauth.ProviderGoogle)
			if err != nil {
				t.Fatalf("minting the state: %v", err)
			}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
				socialLoginPrefix+"/"+oauth.ProviderGoogle+"/callback?code=real&state="+state, nil)
			credential(req)
			req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})
			req.AddCookie(&http.Cookie{Name: OAuthLinkCookieName, Value: oauthLinkCookieValue})

			rec := httptest.NewRecorder()
			linkHandler(sessionOnlyAuth{session}, social).ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("link callback with %s = %d, want 401\nbody: %s", name, rec.Code, rec.Body)
			}
			if len(social.inputs) != 0 {
				t.Errorf("the use case was called %d time(s) without a valid session. A link "+
					"cookie a stranger set themselves must not bind a provider to any user.", len(social.inputs))
			}
			if c := cookieNamed(rec, SessionCookieName); c != nil {
				t.Errorf("the refusal minted a %s cookie", SessionCookieName)
			}
			if strings.Contains(rec.Body.String(), `"token"`) {
				t.Errorf("the refusal body carries a token: %s", rec.Body)
			}
		})
	}
}

func TestACallbackWithoutTheLinkCookieDoesNotLink(t *testing.T) {
	t.Parallel()

	session := newFakeAuth()
	social := &recordingSocial{
		fakeSocial: newFakeSocial(),
		result: auth.LoginResult{
			Token:     "a-fresh-session",
			ExpiresAt: connectedAccountCreatedAt,
		},
	}
	state, err := oauth.NewState(oauth.ProviderGoogle)
	if err != nil {
		t.Fatalf("minting the state: %v", err)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		socialLoginPrefix+"/"+oauth.ProviderGoogle+"/callback?code=real&state="+state, nil)
	req.AddCookie(&http.Cookie{Name: OAuthStateCookieName, Value: state})

	rec := httptest.NewRecorder()
	linkHandler(sessionOnlyAuth{session}, social).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("sign-in callback = %d, want 200\nbody: %s", rec.Code, rec.Body)
	}
	if len(social.inputs) != 1 || !social.inputs[0].LinkTo.ID.IsZero() {
		t.Fatalf("a callback with no link cookie passed LinkTo = %v, want the zero user: %+v",
			len(social.inputs) == 1, social.inputs)
	}
	if c := cookieNamed(rec, SessionCookieName); c == nil || c.Value != "a-fresh-session" {
		t.Errorf("a sign-in callback minted no session cookie, so the two flows have been conflated")
	}
}
