package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/apikeys"
	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/users"
)

const legacyAPIKeySecret = "cafaye_TESTONLYnotArealcredentialTESTONLYnotArealcrede"

// strictAuth only authenticates the one session token the fixture minted, so a
// bearer that falls through to session auth is refused rather than waved through.
type strictAuth struct{ *fakeAuth }

func (s strictAuth) Authenticate(ctx context.Context, token string) (users.User, error) {
	if token != s.token {
		return users.User{}, auth.ErrUnauthenticated
	}
	return s.fakeAuth.Authenticate(ctx, token)
}

func (s strictAuth) ListSessions(ctx context.Context, token string) ([]auth.Session, error) {
	if token != s.token {
		return nil, auth.ErrUnauthenticated
	}
	return s.fakeAuth.ListSessions(ctx, token)
}

// A cafaye_-prefixed bearer is an issued api key too. The prefix rename to
// anywaye_ had no compatibility path, so a live production key fell through
// presentedAPIKey to session auth and made POST /v1/introspections answer 401.
// Every prefix gate goes through presentedAPIKey -> isAPIKeyRequest.
func TestALegacyPrefixedBearerIsTreatedAsAnAPIKey(t *testing.T) {
	t.Parallel()

	auth := strictAuth{newFakeAuth()}
	caller := newFakeAPIKeyCaller(users.User{ID: id.MustNew()}, apikeys.Key{
		ID: id.MustNew(), AccountID: id.MustNew(), Scopes: []string{apikeys.ScopeAccountsRead},
	})
	handler := New(nil, WithAuth(auth), WithAPIKeyCaller(caller))

	cases := []struct {
		name       string
		credential string
		want       int
	}{
		{"a current anywaye_ key", apiKeySecret, http.StatusForbidden},
		{"a legacy cafaye_ key", legacyAPIKeySecret, http.StatusForbidden},
		{"a valid session token", auth.token, http.StatusOK},
		{"an unrecognised bearer", "a-session-shaped-token-that-is-not-signed", http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := apiKeyGet(t, handler, "/v1/sessions", tc.credential)
			if rec.Code != tc.want {
				t.Fatalf("GET /v1/sessions = %d, want %d; body: %s", rec.Code, tc.want, rec.Body)
			}
			if tc.want == http.StatusForbidden {
				p := decodeProblem(t, rec)
				if p.Code != CodeForbidden {
					t.Errorf("code = %q, want %q", p.Code, CodeForbidden)
				}
			}
		})
	}
}

func TestALegacyPrefixedBearerReachesTheAPIKeyAuthenticator(t *testing.T) {
	t.Parallel()

	account, owner, keyID := id.MustNew(), id.MustNew(), id.MustNew()
	subject := legacyAPIKeySecret + "legacy-subject"
	introspector := newFakeIntrospector()
	introspector.claims[subject] = activeClaims(account, owner, keyID, apikeys.ScopeAccountsRead)

	auth := strictAuth{newFakeAuth()}
	caller := newFakeAPIKeyCaller(auth.user, apikeys.Key{
		ID: keyID, AccountID: account, Scopes: []string{apikeys.ScopeAccountsRead},
	})
	handler := New(nil,
		WithAuth(auth), WithTenancy(apiKeyTenancy()),
		WithAPIKeyCaller(caller), WithIntrospection(introspector),
	)

	rec := introspect(t, handler, subject, legacyAPIKeySecret)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/introspections with a legacy key = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	if len(caller.seen) != 1 || caller.seen[0] != legacyAPIKeySecret {
		t.Errorf("the api key authenticator saw %v, want the legacy bearer", caller.seen)
	}
	if len(introspector.asked) != 1 || introspector.asked[0] != subject {
		t.Errorf("the introspector asked about %v, want the body's token", introspector.asked)
	}

}

type failingAPIKeyCaller struct{ seen []string }

func (f *failingAPIKeyCaller) Authenticate(_ context.Context, token string, _ time.Time) (apikeys.Caller, error) {
	f.seen = append(f.seen, token)
	return apikeys.Caller{}, apikeys.ErrNotFound
}

func TestARejectedLegacyBearerStaysOnTheAPIKeyPath(t *testing.T) {
	t.Parallel()

	auth := strictAuth{newFakeAuth()}
	f := newFakeIntrospector()
	caller := &failingAPIKeyCaller{}
	handler := New(nil,
		WithAuth(auth), WithTenancy(apiKeyTenancy()),
		WithAPIKeyCaller(caller), WithIntrospection(f),
	)

	rec := introspect(t, handler, legacyAPIKeySecret+"subject", legacyAPIKeySecret)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("an unknown legacy key = %d, want 401; body: %s", rec.Code, rec.Body)
	}
	if p := decodeProblem(t, rec); p.Code != CodeUnauthorized {
		t.Errorf("code = %q, want %q", p.Code, CodeUnauthorized)
	}
	if len(caller.seen) != 1 || caller.seen[0] != legacyAPIKeySecret {
		t.Errorf("the api key authenticator saw %v, want the legacy bearer once — "+
			"it must not fall through to session auth", caller.seen)
	}
	if len(f.asked) != 0 {
		t.Errorf("the introspector was called %d times on a refused caller", len(f.asked))
	}
}
