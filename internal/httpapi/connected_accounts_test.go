package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/platform/id"
)

type deleteForUserCall struct {
	accountID id.UUID
	userID    id.UUID
}

// fakeConnectedAccounts is the consumer-side double for the connected-account
// surface. It records WHO asked, so the tests can prove the caller id is threaded
// from the credential into the store rather than taken from the request path.
type fakeConnectedAccounts struct {
	mu sync.Mutex

	list      []oauth.ConnectedAccount
	listErr   error
	deleteErr error

	listedFor []id.UUID
	deleted   []deleteForUserCall
}

func (f *fakeConnectedAccounts) ListForUser(_ context.Context, _ id.UUID, userID id.UUID) ([]oauth.ConnectedAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listedFor = append(f.listedFor, userID)
	return f.list, f.listErr
}

func (f *fakeConnectedAccounts) DeleteForUser(_ context.Context, _ id.UUID, accountID, userID id.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, deleteForUserCall{accountID: accountID, userID: userID})
	return f.deleteErr
}

func newFakeConnectedAccounts() *fakeConnectedAccounts { return &fakeConnectedAccounts{} }

func (f *fakeConnectedAccounts) calls() ([]id.UUID, []deleteForUserCall) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]id.UUID(nil), f.listedFor...), append([]deleteForUserCall(nil), f.deleted...)
}

var connectedAccountCreatedAt = time.Date(2026, 11, 3, 9, 14, 2, 0, time.UTC)

func newConnectedAccountsHandler(a Auth, store ConnectedAccounts) http.Handler {
	return New(nil, WithAuth(a), WithConnectedAccounts(store))
}

func TestListConnectedAccountsAnswersOnlyItsCaller(t *testing.T) {
	t.Parallel()

	linkedID := id.MustNew()
	user := newFakeAuth().user
	token := "a-session-token"

	for name, tc := range map[string]struct {
		token      string
		authErr    error
		list       []oauth.ConnectedAccount
		listErr    error
		wantStatus int
		wantBody   string
		wantCalls  int
	}{
		"no credential is refused before the store is read": {
			wantStatus: http.StatusUnauthorized,
			wantBody:   `"code":"unauthorized"`,
		},
		"a scoped api key is refused on the session-only surface": {
			token:      "anywaye_a-machine-key",
			wantStatus: http.StatusForbidden,
			wantBody:   `"code":"forbidden"`,
		},
		"an unusable session is refused": {
			token:      "an-expired-session",
			authErr:    auth.ErrUnauthenticated,
			wantStatus: http.StatusUnauthorized,
			wantBody:   `"code":"unauthorized"`,
		},
		"no links is an empty array, never null": {
			token:      token,
			list:       []oauth.ConnectedAccount{},
			wantStatus: http.StatusOK,
			wantBody:   `{"connected_accounts":[]}`,
			wantCalls:  1,
		},
		"one link carries only the id, provider and creation time": {
			token: token,
			list: []oauth.ConnectedAccount{
				{ID: linkedID, Provider: "google", CreatedAt: connectedAccountCreatedAt},
			},
			wantStatus: http.StatusOK,
			wantBody:   `{"connected_accounts":[{"id":"` + linkedID.String() + `","provider":"google","created_at":"2026-11-03T09:14:02Z"}]}`,
			wantCalls:  1,
		},
		"a store failure is a 500, not an empty list": {
			token:      token,
			listErr:    errors.New("connection refused"),
			wantStatus: http.StatusInternalServerError,
			wantBody:   `"code":"internal"`,
			wantCalls:  1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fakeA := newFakeAuth()
			fakeA.authErr = tc.authErr
			store := &fakeConnectedAccounts{list: tc.list, listErr: tc.listErr}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/connected-accounts", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}

			rec := httptest.NewRecorder()
			newConnectedAccountsHandler(fakeA, store).ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("GET /v1/connected-accounts = %d, want %d\nbody: %s", rec.Code, tc.wantStatus, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("body = %s, want it to contain %s", rec.Body.String(), tc.wantBody)
			}
			listed, deleted := store.calls()
			if len(deleted) != 0 {
				t.Errorf("a list request called DeleteForUser %d time(s)", len(deleted))
			}
			if len(listed) != tc.wantCalls {
				t.Fatalf("ListForUser called %d time(s), want %d", len(listed), tc.wantCalls)
			}
			for _, got := range listed {
				if got != user.ID {
					t.Errorf("ListForUser was asked about user %s, want the session user %s. The caller id "+
						"must come from the credential, never from the request", got, user.ID)
				}
			}
			if ct := rec.Header().Get("Content-Type"); tc.wantStatus == http.StatusOK && ct != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q on the 200, want application/json; charset=utf-8", ct)
			}
		})
	}
}

func TestListConnectedAccountsIsReadableFromTheSessionCookie(t *testing.T) {
	t.Parallel()

	store := &fakeConnectedAccounts{list: []oauth.ConnectedAccount{}}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/connected-accounts", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "a-session-token"})

	rec := httptest.NewRecorder()
	newConnectedAccountsHandler(newFakeAuth(), store).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET with only the session cookie = %d, want 200\nbody: %s", rec.Code, rec.Body)
	}
	if got := rec.Body.String(); got != "{\"connected_accounts\":[]}\n" {
		t.Errorf("body = %q, want the empty-array shape exactly", got)
	}
}

func TestAListEntryCarriesNoCredentialOrProviderIdentity(t *testing.T) {
	t.Parallel()

	store := &fakeConnectedAccounts{list: []oauth.ConnectedAccount{{
		ID:        id.MustNew(),
		Provider:  "google",
		CreatedAt: connectedAccountCreatedAt,
	}}}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/connected-accounts", nil)
	req.Header.Set("Authorization", "Bearer a-session-token")

	rec := httptest.NewRecorder()
	newConnectedAccountsHandler(newFakeAuth(), store).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d, want 200\nbody: %s", rec.Code, rec.Body)
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	entries := body["connected_accounts"].([]any)
	entry := entries[0].(map[string]any)
	if len(entry) != 3 {
		t.Errorf("entry has %d fields, want exactly id, provider and created_at: %v", len(entry), entry)
	}
	for _, leak := range []string{"token", "secret", "email", "provider_uid", "user_id", "digest"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), leak) {
			t.Errorf("the response mentions %q, which must never leave this surface: %s", leak, rec.Body)
		}
	}
}

func TestDeleteConnectedAccountIsScopedByIdAndCaller(t *testing.T) {
	t.Parallel()

	user := newFakeAuth().user
	linkedID := id.MustNew()

	for name, tc := range map[string]struct {
		segment    string
		token      string
		apiKey     bool
		deleteErr  error
		wantStatus int
		wantBody   string
		wantCalls  int
	}{
		"no credential is refused before the id is parsed": {
			segment:    "not-a-uuid",
			wantStatus: http.StatusUnauthorized,
			wantBody:   `"code":"unauthorized"`,
		},
		"a scoped api key is refused": {
			segment:    linkedID.String(),
			apiKey:     true,
			wantStatus: http.StatusForbidden,
			wantBody:   `"code":"forbidden"`,
		},
		"a malformed id follows the repo's 404 refusal": {
			segment:    "not-a-uuid",
			token:      "a-session-token",
			wantStatus: http.StatusNotFound,
			wantBody:   `"code":"not_found"`,
		},
		"one belonging to the caller is deleted": {
			segment:    linkedID.String(),
			token:      "a-session-token",
			wantStatus: http.StatusNoContent,
			wantCalls:  1,
		},
		"one belonging to somebody else is a 404, not a 403": {
			segment:    linkedID.String(),
			token:      "a-session-token",
			deleteErr:  oauth.ErrNotFound,
			wantStatus: http.StatusNotFound,
			wantBody:   `"code":"not_found"`,
			wantCalls:  1,
		},
		"a store failure is a 500": {
			segment:    linkedID.String(),
			token:      "a-session-token",
			deleteErr:  errors.New("connection refused"),
			wantStatus: http.StatusInternalServerError,
			wantBody:   `"code":"internal"`,
			wantCalls:  1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store := &fakeConnectedAccounts{deleteErr: tc.deleteErr}
			req := httptest.NewRequestWithContext(context.Background(), http.MethodDelete,
				"/v1/connected-accounts/"+tc.segment, nil)
			if tc.apiKey {
				req.Header.Set("Authorization", "Bearer anywaye_a-machine-key")
			} else if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}

			rec := httptest.NewRecorder()
			newConnectedAccountsHandler(newFakeAuth(), store).ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("DELETE /v1/connected-accounts/%s = %d, want %d\nbody: %s",
					tc.segment, rec.Code, tc.wantStatus, rec.Body)
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("body = %s, want it to contain %s", rec.Body.String(), tc.wantBody)
			}
			listed, deleted := store.calls()
			if len(listed) != 0 {
				t.Errorf("a delete request called ListForUser %d time(s)", len(listed))
			}
			if len(deleted) != tc.wantCalls {
				t.Fatalf("DeleteForUser called %d time(s), want %d", len(deleted), tc.wantCalls)
			}
			for _, call := range deleted {
				if call.userID != user.ID {
					t.Errorf("DeleteForUser was scoped to user %s, want the session user %s", call.userID, user.ID)
				}
				if tc.wantCalls == 1 && call.accountID != linkedID {
					t.Errorf("DeleteForUser was scoped to id %s, want %s", call.accountID, linkedID)
				}
			}
		})
	}
}

func TestTheConnectedAccountRoutesAreSessionOnlyAndDeclareNoScope(t *testing.T) {
	t.Parallel()

	for _, route := range []string{
		"GET /v1/connected-accounts",
		"DELETE /v1/connected-accounts/{id}",
	} {
		if scope, declared := accountRouteScopes[route]; declared {
			t.Errorf("%s declares the scope %q in accountRouteScopes. These routes belong to a user, "+
				"not to an account, and a scoped token is refused by sessionCredentialOnly; a scope "+
				"row here would gate nothing.", route, scope)
		}
		for _, mounted := range mountedAccountRoutes() {
			if mounted == route {
				t.Errorf("%s is mounted by registerTenancyRoutes. A connected account belongs to a "+
					"user, so there is no account in the path to scope it by.", route)
			}
		}
	}
}
