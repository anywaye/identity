package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
)

func publicClientBody(origin string) string {
	return fmt.Sprintf(`{"name":"Native product","redirect_uris":["http://127.0.0.1:3000/cb"],`+
		`"grant_types":["authorization_code"],"scopes":["openid","email"],`+
		`"token_endpoint_auth_method":"none","allowed_origins":[%q]}`, origin)
}

func TestPublicRegistrationCarriesTheNewFieldsAndNoSecret(t *testing.T) {
	t.Parallel()

	f := newOIDCFixture(t)
	rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients",
		publicClientBody("http://127.0.0.1:3000"), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST a public client = %d, want 201; body: %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q, want application/json; charset=utf-8", rec.Header().Get("Content-Type"))
	}

	body := rec.JSON
	if _, present := body["client_secret"]; present {
		t.Errorf("the 201 carries a client_secret for a public client: %s", rec.Body)
	}
	if body["token_endpoint_auth_method"] != "none" {
		t.Errorf("token_endpoint_auth_method = %v, want none", body["token_endpoint_auth_method"])
	}
	origins, ok := body["allowed_origins"].([]any)
	if !ok || len(origins) != 1 || origins[0] != "http://127.0.0.1:3000" {
		t.Errorf("allowed_origins = %v, want the registered origin", body["allowed_origins"])
	}
	for _, field := range []string{"id", "client_id", "name", "redirect_uris", "grant_types", "scopes", "created_at"} {
		if _, present := body[field]; !present {
			t.Errorf("the 201 has no %q: %s", field, rec.Body)
		}
	}

	id, _ := body["id"].(string)
	for _, target := range []string{
		"/v1/accounts/" + f.account.String() + "/oidc-clients",
		"/v1/accounts/" + f.account.String() + "/oidc-clients/" + id,
	} {
		read := f.do(t, http.MethodGet, target, "", nil)
		if read.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200; body: %s", target, read.Code, read.Body)
		}
		var fields any = read.JSON
		if target == "/v1/accounts/"+f.account.String()+"/oidc-clients" {
			var list []map[string]any
			if err := json.Unmarshal(read.Body.Bytes(), &list); err != nil {
				t.Fatalf("decoding the client list: %v", err)
			}
			if len(list) != 1 {
				t.Fatalf("the list has %d entries, want 1", len(list))
			}
			fields = list[0]
		}
		object := fields.(map[string]any)
		if _, present := object["client_secret"]; present {
			t.Errorf("GET %s exposes a client_secret: %s", target, read.Body)
		}
		if object["token_endpoint_auth_method"] != "none" {
			t.Errorf("GET %s auth method = %v, want none", target, object["token_endpoint_auth_method"])
		}
	}
}

func TestConfidentialRegistrationStillHasASecretAndTheDefaultFields(t *testing.T) {
	t.Parallel()

	f := newOIDCFixture(t)
	rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients",
		`{"name":"Anytalk","redirect_uris":["https://app.example.com/cb"],`+
			`"grant_types":["authorization_code"],"scopes":["openid"]}`, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST a confidential client = %d, want 201; body: %s", rec.Code, rec.Body)
	}

	body := rec.JSON
	secret, _ := body["client_secret"].(string)
	if len(secret) < 43 {
		t.Errorf("client_secret = %q, want the one-time credential", secret)
	}
	if body["token_endpoint_auth_method"] != "client_secret_basic" {
		t.Errorf("token_endpoint_auth_method = %v, want client_secret_basic", body["token_endpoint_auth_method"])
	}
	if origins, ok := body["allowed_origins"].([]any); !ok || len(origins) != 0 {
		t.Errorf("allowed_origins = %v, want []", body["allowed_origins"])
	}
}

func TestPublicRegistrationRefusesInvalidFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		body          string
		wantField     string
		wantFieldCode string
	}{
		{
			name:          "unsupported auth method",
			body:          `{"name":"Native","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"token_endpoint_auth_method":"client_secret_post"}`,
			wantField:     "token_endpoint_auth_method",
			wantFieldCode: "unsupported",
		},
		{
			name:          "a wildcard origin",
			body:          publicClientBody("https://*.example.com"),
			wantField:     "allowed_origins",
			wantFieldCode: "invalid_format",
		},
		{
			name:          "an origin with a path",
			body:          publicClientBody("https://app.example.com/cb"),
			wantField:     "allowed_origins",
			wantFieldCode: "invalid_format",
		},
		{
			name:          "plain http off loopback",
			body:          publicClientBody("http://app.example.com"),
			wantField:     "allowed_origins",
			wantFieldCode: "invalid_format",
		},
		{
			name: "an unknown field",
			body: `{"name":"Native","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"token_endpoint_auth_method":"none","allowedOrigens":[]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := newOIDCFixture(t)
			rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients", tt.body, nil)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("POST = %d, want 422; body: %s", rec.Code, rec.Body)
			}
			if rec.Header().Get("Content-Type") != "application/problem+json" {
				t.Errorf("Content-Type = %q, want application/problem+json", rec.Header().Get("Content-Type"))
			}
			p := decodeProblem(t, rec.ResponseRecorder)
			if p.Code != CodeValidationFailed {
				t.Errorf("code = %q, want %q", p.Code, CodeValidationFailed)
			}
			if tt.wantField == "" {
				return
			}
			want := []FieldError{{Field: tt.wantField, Code: tt.wantFieldCode}}
			if !slices.Equal(p.Errors, want) {
				t.Errorf("errors = %v, want %v", p.Errors, want)
			}
		})
	}
}
