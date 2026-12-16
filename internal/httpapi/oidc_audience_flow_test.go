package httpapi

import (
	"fmt"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/oidc"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/id"
)

func registerAudienceFixture(t *testing.T, audience string) (*oidcFixture, registered) {
	t.Helper()

	f := newOIDCFixture(t)
	body := fmt.Sprintf(`{"name":"Anytalk","redirect_uris":[%q],`+
		`"grant_types":["authorization_code","refresh_token"],`+
		`"scopes":["openid","email","profile","accounts"],`+
		`"audience":%q}`, oidcTestRedirect, audience)
	rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients", body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("registering a client = %d, want 201; body: %s", rec.Code, rec.Body)
	}
	var created oidcClientCreatedResponse
	mustJSON(t, rec.Body.Bytes(), &created)
	if created.Audience != audience {
		t.Fatalf("the registration's audience = %q, want %q", created.Audience, audience)
	}
	return f, registered{
		ID: created.ID, ClientID: created.ClientID, ClientSecret: created.ClientSecret,
		Email: f.email, Password: oidcTestPassword,
	}
}

func tokenAudiences(t *testing.T, claims map[string]any) []string {
	t.Helper()

	values, ok := claims["aud"].([]any)
	if !ok {
		t.Fatalf("the token's aud is %T, want an array: %v", claims["aud"], claims)
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			t.Fatalf("the token's aud has a non-string member: %v", value)
		}
		out = append(out, text)
	}
	return out
}

func TestTheAccessTokenAudienceIsTheResourceWhileTheIDTokenKeepsTheClient(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		audience string
	}{
		{name: "no audience registered"},
		{name: "gateway registered", audience: "gateway"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f, client := registerAudienceFixture(t, tt.audience)
			wantAccessAud := tt.audience
			if wantAccessAud == "" {
				wantAccessAud = client.ClientID
			}
			verifier, challenge := codeVerifier(t)
			loginURL := f.authorize(t, client, challenge, "state-audience", "nonce-audience", nil)
			login := f.login(t, loginURL, client.Email, client.Password)
			code := mustCode(t, login.Header().Get("Location"))

			tokens := f.exchange(t, client, code, verifier, oidcTestRedirect)
			if tokens.Code != http.StatusOK {
				t.Fatalf("token exchange = %d, want 200; body: %s", tokens.Code, tokens.Body)
			}
			access, ok := tokens.JSON["access_token"].(string)
			if !ok {
				t.Fatalf("no access_token: %s", tokens.Body)
			}
			accessClaims := f.verify(t, access)
			gotAud := tokenAudiences(t, accessClaims)
			if len(gotAud) != 1 || gotAud[0] != wantAccessAud {
				t.Errorf("access_token aud = %v, want [%s]", gotAud, wantAccessAud)
			}
			if _, present := accessClaims["account_id"]; present {
				t.Errorf("an authorization with no account_id got one: %v", accessClaims)
			}

			idToken, ok := tokens.JSON["id_token"].(string)
			if !ok {
				t.Fatalf("no id_token: %s", tokens.Body)
			}
			idClaims := f.verify(t, idToken)
			gotID := tokenAudiences(t, idClaims)
			wantID := []string{client.ClientID}
			if tt.audience != "" {
				wantID = append(wantID, tt.audience)
			}
			if len(gotID) != len(wantID) || !containsString(gotID, client.ClientID) ||
				(tt.audience != "" && !containsString(gotID, tt.audience)) {
				t.Errorf("id_token aud = %v, want %v", gotID, wantID)
			}
			if idClaims["azp"] != client.ClientID {
				t.Errorf("id_token azp = %v, want %s", idClaims["azp"], client.ClientID)
			}
			if idClaims["scope"] == nil && accessClaims["scope"] == nil {
				t.Error("neither token carries the scope claim")
			}
		})
	}
}

func (f *oidcFixture) authorizeWith(t *testing.T, client registered, challenge, state, nonce, accountID string, post bool) *oidcResponse {
	t.Helper()

	values := url.Values{
		"client_id":             {client.ClientID},
		"redirect_uri":          {oidcTestRedirect},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if accountID != "" {
		values.Set("account_id", accountID)
	}
	if post {
		return f.do(t, http.MethodPost, oidc.PathAuthorize, "", values)
	}
	return f.do(t, http.MethodGet, oidc.PathAuthorize+"?"+values.Encode(), "", nil)
}

func TestAnAuthorizationRequestRefusesAMalformedAccountID(t *testing.T) {
	t.Parallel()

	for _, post := range []bool{false, true} {
		t.Run(fmt.Sprintf("post=%v", post), func(t *testing.T) {
			t.Parallel()

			f, client := registerAudienceFixture(t, "gateway")
			_, challenge := codeVerifier(t)
			rec := f.authorizeWith(t, client, challenge, "state-bad-account", "nonce-bad-account", "not-a-uuid", post)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("authorize = %d, want 400; body: %s", rec.Code, rec.Body)
			}
			if rec.Header().Get("Content-Type") != "application/problem+json" {
				t.Errorf("Content-Type = %q, want application/problem+json", rec.Header().Get("Content-Type"))
			}
			p := decodeProblem(t, rec.ResponseRecorder)
			if p.Code != CodeInvalidRequest {
				t.Errorf("code = %q, want %q", p.Code, CodeInvalidRequest)
			}
			if strings.Contains(rec.Body.String(), "not-a-uuid") {
				t.Errorf("the refusal echoed the caller's value: %s", rec.Body)
			}
		})
	}
}

func TestAnAccountBoundAuthorizationMintsAnAccountScopedTokenOnlyForMembers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		member    bool
		post      bool
		wantToken bool
		wantError string
	}{
		{name: "member by GET", member: true, wantToken: true},
		{name: "member by POST", member: true, post: true, wantToken: true},
		{name: "non-member", wantError: "invalid_grant"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f, client := registerAudienceFixture(t, "gateway")
			accountID := f.account
			if !tt.member {
				accountID, _ = f.otherAccount(t)
			}
			verifier, challenge := codeVerifier(t)
			rec := f.authorizeWith(t, client, challenge, "state-account", "nonce-account", accountID.String(), tt.post)
			if rec.Code != http.StatusFound {
				t.Fatalf("authorize = %d, want 302; body: %s", rec.Code, rec.Body)
			}
			loginURL := rec.Header().Get("Location")
			login := f.login(t, loginURL, client.Email, client.Password)
			code := mustCode(t, login.Header().Get("Location"))

			tokens := f.exchange(t, client, code, verifier, oidcTestRedirect)
			if !tt.wantToken {
				if tokens.Code != http.StatusBadRequest {
					t.Fatalf("token exchange for a non-member = %d, want 400; body: %s", tokens.Code, tokens.Body)
				}
				if tokens.JSON["error"] != tt.wantError {
					t.Errorf("error = %v, want %q; body: %s", tokens.JSON["error"], tt.wantError, tokens.Body)
				}
				if access, present := tokens.JSON["access_token"]; present {
					t.Errorf("a non-member got a token: %v", access)
				}
				return
			}
			if tokens.Code != http.StatusOK {
				t.Fatalf("token exchange = %d, want 200; body: %s", tokens.Code, tokens.Body)
			}
			access, _ := tokens.JSON["access_token"].(string)
			claims := f.verify(t, access)
			if claims["account_id"] != accountID.String() {
				t.Errorf("account_id = %v, want %s", claims["account_id"], accountID)
			}
			if got := tokenAudiences(t, claims); len(got) != 1 || got[0] != "gateway" {
				t.Errorf("access_token aud = %v, want [gateway]", got)
			}
		})
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func seedRefresh(t *testing.T, f *oidcFixture, clientID string, accountID *id.UUID) string {
	t.Helper()

	// Fixture setup runs in its own request transaction with an explicit
	// account identity, so the RLS-protected client lookup sees the row.
	rp := f.pool.(*dbtest.RequestPool)
	q, finish := dbtest.BeginRequest(rp.BasePool(), 10*time.Second)
	defer finish(true)
	// The client was registered under the fixture's own account; the refresh
	// token may name a different account, but the lookup is scoped to the
	// registration's account.
	if err := dbtest.BeginAccount(t.Context(), q, f.account.String()); err != nil {
		t.Fatalf("beginning account %s: %v", f.account, err)
	}
	store := oidc.NewStore(q)
	client, err := store.ClientByClientID(t.Context(), q, clientID)
	if err != nil {
		t.Fatalf("looking the client up: %v", err)
	}
	value, digest, err := oidc.NewRefreshTokenValue()
	if err != nil {
		t.Fatalf("NewRefreshTokenValue: %v", err)
	}
	if err := store.CreateRefreshToken(t.Context(), q, oidc.NewRefreshToken{
		ID:          id.MustNew(),
		ClientRowID: client.ID,
		Subject:     f.owner,
		TokenDigest: digest,
		Scopes:      []string{oidc.ScopeOpenID},
		AccountID:   accountID,
		IssuedAt:    clock.System{}.Now(),
		ExpiresAt:   clock.System{}.Now().Add(oidc.RefreshTokenTTL),
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}
	return value
}

func (f *oidcFixture) refresh(t *testing.T, client registered, value string) *oidcResponse {
	t.Helper()

	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {value}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, oidc.PathToken, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Basic "+basicAuth(client.ClientID, client.ClientSecret))

	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return newResponse(rec)
}

func TestRefreshPreservesTheAudienceAndRevalidatesTheAccountBinding(t *testing.T) {
	t.Parallel()

	f, client := registerAudienceFixture(t, "gateway")
	accountID, err := f.tenantAccount(t, f.owner)
	if err != nil {
		t.Fatalf("creating an account: %v", err)
	}

	value := seedRefresh(t, f, client.ClientID, &accountID)
	tokens := f.refresh(t, client, value)
	if tokens.Code != http.StatusOK {
		t.Fatalf("refresh = %d, want 200; body: %s", tokens.Code, tokens.Body)
	}
	access, _ := tokens.JSON["access_token"].(string)
	claims := f.verify(t, access)
	if claims["account_id"] != accountID.String() {
		t.Errorf("account_id = %v, want %s", claims["account_id"], accountID)
	}
	if got := tokenAudiences(t, claims); len(got) != 1 || got[0] != "gateway" {
		t.Errorf("refreshed access_token aud = %v, want [gateway]", got)
	}
	if _, present := tokens.JSON["refresh_token"]; !present {
		t.Error("the rotation did not return a new refresh token")
	}

	// The DELETE is itself RLS-protected: it needs the account identity on
	// the connection that performs it, otherwise it matches zero rows and
	// the refresh below would still see a live membership.
	rp := f.pool.(*dbtest.RequestPool)
	q, finish := dbtest.BeginRequest(rp.BasePool(), 10*time.Second)
	if err := dbtest.BeginAccount(t.Context(), q, accountID.String()); err != nil {
		t.Fatalf("beginning account %s: %v", accountID, err)
	}
	if _, err := q.Exec(t.Context(), `DELETE FROM account_users WHERE account_id = $1 AND user_id = $2`, accountID, f.owner); err != nil {
		t.Fatalf("removing membership: %v", err)
	}
	finish(true)
	value = seedRefresh(t, f, client.ClientID, &accountID)
	tokens = f.refresh(t, client, value)
	if tokens.Code != http.StatusBadRequest || tokens.JSON["error"] != "invalid_grant" {
		t.Fatalf("refresh after membership removal = %d, want 400 invalid_grant; body: %s", tokens.Code, tokens.Body)
	}
}
