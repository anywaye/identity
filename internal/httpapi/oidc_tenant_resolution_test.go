package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/oidc"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"github.com/anywaye/identity/internal/platform/id"
)

// The hosted playground's identity origin is not registered in applications:
// tenant resolution on /oidc/* must fall back to the default tenant for it
// instead of treating the dynamic OIDC client_id as an application key.
const hostedOIDCOrigin = "https://dev-auth.anywaye.com"

func (f *oidcFixture) doWithOrigin(t *testing.T, method, target, origin string, form url.Values, body, session string) *oidcResponse {
	t.Helper()

	var reader io.Reader
	switch {
	case form != nil:
		reader = strings.NewReader(form.Encode())
	case body != "":
		reader = strings.NewReader(body)
	default:
		reader = strings.NewReader("")
	}

	req := httptest.NewRequestWithContext(context.Background(), method, target, reader)
	switch {
	case form != nil:
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case body != "":
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", oidcTestUserAgent)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if session != "" {
		req.Header.Set("Authorization", "Bearer "+session)
	} else if cookie := f.jar.header(); cookie != "" {
		req.Header.Set("Cookie", cookie)
	}

	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	f.jar.absorb(rec.Result().Cookies())
	return newResponse(rec)
}

func registerHostedPublicClient(t *testing.T, f *oidcFixture, accountID id.UUID, session, origin, audience string) registered {
	t.Helper()

	body := fmt.Sprintf(`{"name":"Anytalk","redirect_uris":[%q],`+
		`"grant_types":["authorization_code"],"scopes":["openid","email"],`+
		`"token_endpoint_auth_method":"none","allowed_origins":[%q],"audience":%q}`,
		oidcTestRedirect, origin, audience)
	rec := f.doWithOrigin(t, http.MethodPost, "/v1/accounts/"+accountID.String()+"/oidc-clients",
		origin, nil, body, session)
	if rec.Code != http.StatusCreated {
		t.Fatalf("registering a public client = %d, want 201; body: %s", rec.Code, rec.Body)
	}
	if _, present := rec.JSON["client_secret"]; present {
		t.Fatal("a public client was given a secret")
	}
	clientID, _ := rec.JSON["client_id"].(string)
	// NewClientID encodes 32 random bytes: 43 base64url characters, never an
	// applications registry key.
	if len(clientID) != 43 {
		t.Fatalf("client_id = %q (%d chars), want a 43-char random handle", clientID, len(clientID))
	}
	return registered{
		ID:       rec.JSON["id"].(string),
		ClientID: clientID,
		Email:    f.email,
		Password: oidcTestPassword,
	}
}

func (f *oidcFixture) hostedAuthorize(t *testing.T, clientID, accountID, origin, challenge string) *oidcResponse {
	t.Helper()

	params := url.Values{
		"client_id":             []string{clientID},
		"redirect_uri":          []string{oidcTestRedirect},
		"response_type":         []string{"code"},
		"scope":                 []string{"openid email"},
		"state":                 []string{"state-hosted"},
		"nonce":                 []string{"nonce-hosted"},
		"code_challenge":        []string{challenge},
		"code_challenge_method": []string{"S256"},
		"account_id":            []string{accountID},
	}
	return f.doWithOrigin(t, http.MethodGet, oidc.PathAuthorize+"?"+params.Encode(), origin, nil, "", "")
}

func hostedPublicExchange(t *testing.T, f *oidcFixture, clientID, code, verifier, origin string) *oidcResponse {
	t.Helper()

	form := url.Values{
		"client_id":     []string{clientID},
		"grant_type":    []string{"authorization_code"},
		"code":          []string{code},
		"redirect_uri":  []string{oidcTestRedirect},
		"code_verifier": []string{verifier},
	}
	return f.doWithOrigin(t, http.MethodPost, oidc.PathToken, origin, form, "", "")
}

func assertOIDCRefusal(t *testing.T, rec *oidcResponse) {
	t.Helper()

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Location"); got != "" {
		t.Errorf("a refused request carried a redirect to %q", got)
	}
	if rec.JSON["error"] != "invalid_request" {
		t.Errorf("error = %v, want invalid_request; body: %s", rec.JSON["error"], rec.Body)
	}
	if strings.Contains(rec.Header().Get("Content-Type"), "problem+json") {
		t.Errorf("Content-Type = %q, want RFC 6749 JSON", rec.Header().Get("Content-Type"))
	}
}

func TestHostedOIDCPublicPKCEFlowResolvesTenantWithoutClientIDLookup(t *testing.T) {
	t.Parallel()

	f := newOIDCFixtureWithTenantResolver(t)
	client := registerHostedPublicClient(t, f, f.account, "", hostedOIDCOrigin, "gateway")

	verifier, challenge := codeVerifier(t)
	authorize := f.hostedAuthorize(t, client.ClientID, f.account.String(), hostedOIDCOrigin, challenge)
	if authorize.Code != http.StatusFound {
		t.Fatalf("GET /oidc/authorize = %d, want 302; body: %s", authorize.Code, authorize.Body)
	}
	loginURL := authorize.Header().Get("Location")
	if !strings.HasPrefix(loginURL, oidc.PathLogin+"/") {
		t.Fatalf("the browser was sent to %q, want the login page", loginURL)
	}

	login := f.login(t, loginURL, client.Email, client.Password)
	if login.Code != http.StatusFound {
		t.Fatalf("POST the login form = %d, want 302; body: %s", login.Code, login.Body)
	}
	code := mustCode(t, login.Header().Get("Location"))

	tokens := hostedPublicExchange(t, f, client.ClientID, code, verifier, hostedOIDCOrigin)
	if tokens.Code != http.StatusOK {
		t.Fatalf("POST /oidc/token = %d, want 200; body: %s", tokens.Code, tokens.Body)
	}
	access, _ := tokens.JSON["access_token"].(string)
	if access == "" {
		t.Fatalf("no access_token in %s", tokens.Body)
	}
	if idToken, _ := tokens.JSON["id_token"].(string); idToken == "" {
		t.Errorf("no id_token in %s", tokens.Body)
	}
	claims := f.verify(t, access)
	if aud := tokenAudiences(t, claims); len(aud) != 1 || aud[0] != "gateway" {
		t.Errorf("access_token aud = %v, want [gateway]", aud)
	}
	if claims["account_id"] != f.account.String() {
		t.Errorf("access_token account_id = %v, want %s", claims["account_id"], f.account)
	}
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("generating random bytes: %v", err)
	}
	return hex.EncodeToString(raw)
}

func seedTenantApplication(t *testing.T, f *oidcFixture, suffix, key, domain string) id.UUID {
	t.Helper()

	_, owner := dbtest.Package(t)
	tenantID := id.MustNew()
	if _, err := owner.Exec(t.Context(),
		`INSERT INTO tenants (id, key, name) VALUES ($1, $2, $3)`,
		tenantID, key+"-"+suffix, key); err != nil {
		t.Fatalf("seeding tenant %s: %v", key, err)
	}
	if _, err := owner.Exec(t.Context(),
		`INSERT INTO applications (key, name, domain, tenant_id) VALUES ($1, $2, $3, $4)`,
		key+"-"+suffix, key, domain, tenantID); err != nil {
		t.Fatalf("seeding application %s: %v", key, err)
	}
	return tenantID
}

func TestHostedOIDCProtocolRefusesUnknownAndMismatchedApplicationKeys(t *testing.T) {
	t.Parallel()

	f := newOIDCFixtureWithTenantResolver(t)
	client := registerHostedPublicClient(t, f, f.account, "", hostedOIDCOrigin, "")
	suffix := randomHex(t, 4)
	seedTenantApplication(t, f, suffix, "tenant-fix-app-a", "tenant-fix-a-"+suffix+".test")
	seedTenantApplication(t, f, suffix, "tenant-fix-app-b", "tenant-fix-b-"+suffix+".test")

	cases := []struct {
		name   string
		method string
		target string
		origin string
		form   url.Values
	}{
		{
			name:   "unknown application key on authorize",
			method: http.MethodGet,
			target: "/oidc/authorize?application=netflix&client_id=" + client.ClientID,
			origin: hostedOIDCOrigin,
		},
		{
			name:   "unknown application key on token",
			method: http.MethodPost,
			target: "/oidc/token?application=netflix",
			origin: hostedOIDCOrigin,
			form:   url.Values{"client_id": []string{client.ClientID}, "grant_type": []string{"authorization_code"}},
		},
		{
			name:   "application key disagreeing with Origin on authorize",
			method: http.MethodGet,
			target: "/oidc/authorize?application=tenant-fix-app-a-" + suffix + "&client_id=" + client.ClientID,
			origin: "https://tenant-fix-b-" + suffix + ".test",
		},
		{
			name:   "application key disagreeing with Origin on token",
			method: http.MethodPost,
			target: "/oidc/token?application=tenant-fix-app-a-" + suffix,
			origin: "https://tenant-fix-b-" + suffix + ".test",
			form:   url.Values{"client_id": []string{client.ClientID}, "grant_type": []string{"authorization_code"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.doWithOrigin(t, tc.method, tc.target, tc.origin, tc.form, "", "")
			assertOIDCRefusal(t, rec)
		})
	}
}

func TestHostedOIDCRefusesClientFromAnotherAccountOrTenant(t *testing.T) {
	t.Parallel()

	f := newOIDCFixtureWithTenantResolver(t)
	mine := registerHostedPublicClient(t, f, f.account, "", hostedOIDCOrigin, "")

	otherAccount, otherSession := f.otherAccount(t)
	theirs := registerHostedPublicClient(t, f, otherAccount, otherSession, hostedOIDCOrigin, "")

	// A registration in another tenant cannot be borrowed here either. Seed a
	// tenant-owned user, account and client outside the request's tenant.
	suffix := randomHex(t, 4)
	otherTenant := seedTenantApplication(t, f, suffix, "tenant-fix-other", "tenant-fix-other-"+suffix+".test")
	_, owner := dbtest.Package(t)
	strangerUser := id.MustNew()
	strangerAccount := id.MustNew()
	strangerClientID := base64.RawURLEncoding.EncodeToString([]byte("tenant-isolated-client-" + suffix + "0000")[:32])
	tx, err := owner.Begin(t.Context())
	if err != nil {
		t.Fatalf("beginning the foreign fixture transaction: %v", err)
	}
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, email, password_digest, tenant_id) VALUES ($1, $2, $3, $4)`,
			[]any{strangerUser, "tenant-client-" + suffix + "@example.com", strings.Repeat("x", 64), otherTenant}},
		{`INSERT INTO accounts (id, name, slug, personal) VALUES ($1, $2, $3, false)`,
			[]any{strangerAccount, "Foreign tenant", "foreign-tenant-" + suffix}},
		// FORCE RLS covers the owner role too; the membership INSERT needs the
		// same begin_account identity an account-scoped request would carry.
		{`SELECT anywaye.begin_account($1)`, []any{strangerAccount}},
		{`INSERT INTO account_users (account_id, user_id, role) VALUES ($1, $2, 'owner')`,
			[]any{strangerAccount, strangerUser}},
		{`INSERT INTO oidc_clients
			(account_id, client_id, name, redirect_uris, grant_types, scopes,
			 token_endpoint_auth_method, allowed_origins, created_by)
			VALUES ($1, $2, 'Foreign client', array[$3], array['authorization_code'],
			        array['openid','email'], 'none', array[$4], $5)`,
			[]any{strangerAccount, strangerClientID, oidcTestRedirect, hostedOIDCOrigin, strangerUser}},
		{`SELECT anywaye.begin_account(null)`, nil},
	} {
		if _, err := tx.Exec(t.Context(), stmt.sql, stmt.args...); err != nil {
			_ = tx.Rollback(t.Context())
			t.Fatalf("seeding the foreign client: %v\n%s", err, stmt.sql)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatalf("committing the foreign fixture: %v", err)
	}

	_, controlChallenge := codeVerifier(t)
	for name, clientID := range map[string]string{
		"another account": theirs.ClientID,
		"another tenant":  strangerClientID,
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.hostedAuthorize(t, clientID, f.account.String(), hostedOIDCOrigin, controlChallenge)
			// The OIDC provider refuses a client outside the request's account
			// before it can issue an authorization code.
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body: %s", rec.Code, rec.Body)
			}
			if got := rec.Header().Get("Location"); got != "" {
				t.Errorf("a refused request carried a redirect to %q", got)
			}
			if body := rec.Body.String(); !strings.Contains(body, "unable to retrieve client by id") {
				t.Errorf("body = %q, want the provider's client lookup refusal", body)
			}
		})
	}

	// Control: the client registered in this request's account still starts the
	// flow under the same resolver and Origin, so the refusals above are scoped.
	control := f.hostedAuthorize(t, mine.ClientID, f.account.String(), hostedOIDCOrigin, controlChallenge)
	if control.Code != http.StatusFound {
		t.Fatalf("control authorize = %d, want 302; body: %s", control.Code, control.Body)
	}
	if !strings.HasPrefix(control.Header().Get("Location"), oidc.PathLogin+"/") {
		t.Fatalf("control authorize sent the browser to %q, want the login page", control.Header().Get("Location"))
	}
}
