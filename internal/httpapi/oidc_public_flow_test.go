package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/oidc"
)

// publicExchange presents only client_id: the whole point of a public client
// is that it has no secret to put in a Basic header or a form field. An empty
// verifier omits the field, so the "nothing was sent" case is representable.
func (f *oidcFixture) publicExchange(t *testing.T, clientID, code, verifier string) *oidcResponse {
	t.Helper()

	form := url.Values{
		"client_id":    []string{clientID},
		"grant_type":   []string{"authorization_code"},
		"code":         []string{code},
		"redirect_uri": []string{oidcTestRedirect},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, oidc.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return newResponse(rec)
}

func registerPublicFixture(t *testing.T) (*oidcFixture, registered) {
	t.Helper()

	f := newOIDCFixture(t)
	body := fmt.Sprintf(`{"name":"Anytalk","redirect_uris":[%q],`+
		`"grant_types":["authorization_code"],"scopes":["openid","email"],`+
		`"token_endpoint_auth_method":"none","allowed_origins":["http://127.0.0.1:3000"]}`, oidcTestRedirect)
	rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients", body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("registering a public client = %d, want 201; body: %s", rec.Code, rec.Body)
	}
	if _, present := rec.JSON["client_secret"]; present {
		t.Fatal("a public client was given a secret")
	}
	clientID, _ := rec.JSON["client_id"].(string)
	return f, registered{ID: rec.JSON["id"].(string), ClientID: clientID, Email: f.email, Password: oidcTestPassword}
}

func TestPublicClientCompletesAuthorizationCodeWithPKCEAndNoSecret(t *testing.T) {
	t.Parallel()

	f, client := registerPublicFixture(t)
	verifier, challenge := codeVerifier(t)
	loginURL := f.authorize(t, client, challenge, "state-public", "nonce-public", nil)
	login := f.login(t, loginURL, client.Email, client.Password)
	code := mustCode(t, login.Header().Get("Location"))

	tokens := f.publicExchange(t, client.ClientID, code, verifier)
	if tokens.Code != http.StatusOK {
		t.Fatalf("public token exchange = %d, want 200; body: %s", tokens.Code, tokens.Body)
	}
	if tokens.JSON["access_token"] == "" || tokens.JSON["access_token"] == nil {
		t.Errorf("no access_token in %s", tokens.Body)
	}
	idToken, ok := tokens.JSON["id_token"].(string)
	if !ok || idToken == "" {
		t.Fatalf("no id_token in %s", tokens.Body)
	}
	claims := f.verify(t, idToken)
	if claims["sub"] == "" {
		t.Errorf("the id_token identifies nobody: %v", claims)
	}
}

func TestPublicClientTokenRefusesBrokenPKCE(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		verifier  string
		wantError string
	}{
		{name: "no code_verifier", wantError: "invalid_request"},
		{name: "a wrong code_verifier", verifier: "not-the-verifier", wantError: "invalid_grant"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f, client := registerPublicFixture(t)
			_, challenge := codeVerifier(t)
			loginURL := f.authorize(t, client, challenge, "state-bad-pkce", "nonce-bad-pkce", nil)
			login := f.login(t, loginURL, client.Email, client.Password)
			code := mustCode(t, login.Header().Get("Location"))

			tokens := f.publicExchange(t, client.ClientID, code, tt.verifier)
			if tokens.Code != http.StatusBadRequest {
				t.Fatalf("token exchange = %d, want 400; body: %s", tokens.Code, tokens.Body)
			}
			if tokens.Header().Get("Content-Type") == "application/problem+json" {
				t.Errorf("the token endpoint answered a problem document; /oidc/* must answer RFC 6749's error object: %s", tokens.Body)
			}
			if tokens.JSON["error"] != tt.wantError {
				t.Errorf("error = %v, want %q; body: %s", tokens.JSON["error"], tt.wantError, tokens.Body)
			}
		})
	}
}
