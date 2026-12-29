package httpapi

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/apikeys"
	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/users"
)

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

type recordingAPIKeyCaller struct{ seen []string }

func (r *recordingAPIKeyCaller) Authenticate(_ context.Context, token string, _ time.Time) (apikeys.Caller, error) {
	r.seen = append(r.seen, token)
	return apikeys.Caller{}, apikeys.ErrNotFound
}

// Only the current prefix is an api key at the door. A casual cafaye_-prefixed
// bearer is not recognised, so it takes the session path and is refused there —
// it never reaches the api_keys index or the introspection route as a token.
func TestOnlyTheCurrentPrefixIsRecognisedAtTheDoor(t *testing.T) {
	t.Parallel()

	a := strictAuth{newFakeAuth()}
	caller := newFakeAPIKeyCaller(users.User{ID: id.MustNew()}, apikeys.Key{
		ID: id.MustNew(), AccountID: id.MustNew(), Scopes: []string{apikeys.ScopeAccountsRead},
	})
	handler := New(nil, WithAuth(a), WithAPIKeyCaller(caller))

	casual := "cafaye_" + strings.TrimPrefix(apiKeySecret, apikeys.Prefix)

	cases := []struct {
		name       string
		credential string
		want       int
	}{
		{"a current anywaye_ key", apiKeySecret, http.StatusForbidden},
		{"a casual cafaye_ bearer", casual, http.StatusUnauthorized},
		{"a valid session token", a.token, http.StatusOK},
		{"an unrecognised bearer", "a-session-shaped-token-that-is-not-signed", http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := apiKeyGet(t, handler, "/v1/sessions", tc.credential)
			if rec.Code != tc.want {
				t.Fatalf("GET /v1/sessions = %d, want %d; body: %s", rec.Code, tc.want, rec.Body)
			}
			if tc.want != http.StatusOK {
				p := decodeProblem(t, rec)
				if tc.want == http.StatusForbidden && p.Code != CodeForbidden {
					t.Errorf("code = %q, want %q", p.Code, CodeForbidden)
				}
				if tc.want == http.StatusUnauthorized && p.Code != CodeUnauthorized {
					t.Errorf("code = %q, want %q", p.Code, CodeUnauthorized)
				}
			}
		})
	}
}

func TestACasualLegacyBearerNeverReachesTheAPIKeyAuthenticator(t *testing.T) {
	t.Parallel()

	a := strictAuth{newFakeAuth()}
	f := newFakeIntrospector()
	caller := &recordingAPIKeyCaller{}
	handler := New(nil,
		WithAuth(a), WithTenancy(apiKeyTenancy()),
		WithAPIKeyCaller(caller), WithIntrospection(f),
	)

	casual := "cafaye_" + strings.TrimPrefix(apiKeySecret, apikeys.Prefix)
	rec := introspect(t, handler, casual+"subject", casual)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /v1/introspections with a casual cafaye_ bearer = %d, want 401; body: %s", rec.Code, rec.Body)
	}
	if p := decodeProblem(t, rec); p.Code != CodeUnauthorized {
		t.Errorf("code = %q, want %q", p.Code, CodeUnauthorized)
	}
	if len(caller.seen) != 0 {
		t.Errorf("the api key authenticator saw %v, want nothing — the bearer must be unrecognised", caller.seen)
	}
	if len(f.asked) != 0 {
		t.Errorf("the introspector was called %d times on a refused caller", len(f.asked))
	}
}
