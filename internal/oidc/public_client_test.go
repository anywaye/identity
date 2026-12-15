package oidc

import (
	"errors"
	"slices"
	"testing"
)

func TestValidateTokenEndpointAuthMethod(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		give     string
		want     string
		wantCode string
	}{
		{name: "absent defaults to basic", give: "", want: AuthMethodBasic},
		{name: "basic", give: AuthMethodBasic, want: AuthMethodBasic},
		{name: "none", give: AuthMethodNone, want: AuthMethodNone},
		{name: "surrounding space is trimmed", give: "  none  ", want: AuthMethodNone},
		{name: "post is not supported", give: "client_secret_post", wantCode: CodeUnsupported},
		{name: "private key jwt is not supported", give: "private_key_jwt", wantCode: CodeUnsupported},
		{name: "the value is case sensitive", give: "NONE", wantCode: CodeUnsupported},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := ValidateTokenEndpointAuthMethod(tt.give)
			if tt.wantCode != "" {
				var field *FieldError
				if !errors.As(err, &field) {
					t.Fatalf("ValidateTokenEndpointAuthMethod(%q) error = %v, want a *FieldError", tt.give, err)
				}
				if field.Field != "token_endpoint_auth_method" {
					t.Errorf("field = %q, want token_endpoint_auth_method", field.Field)
				}
				if field.Code != tt.wantCode {
					t.Errorf("code = %q, want %q", field.Code, tt.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateTokenEndpointAuthMethod(%q) = %v, want %q", tt.give, err, tt.want)
			}
			if got != tt.want {
				t.Errorf("ValidateTokenEndpointAuthMethod(%q) = %q, want %q", tt.give, got, tt.want)
			}
		})
	}
}

func TestValidateAllowedOrigins(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		give     []string
		want     []string
		wantCode string
	}{
		{name: "absent means no cross-origin client", give: nil, want: []string{}},
		{name: "one https origin", give: []string{"https://app.example.com"}, want: []string{"https://app.example.com"}},
		{name: "https with an explicit port", give: []string{"https://app.example.com:8443"}, want: []string{"https://app.example.com:8443"}},
		{
			name: "deduplicated and sorted",
			give: []string{"https://app.example.com:8443", "https://a.example.com", "https://app.example.com", "https://app.example.com"},
			want: []string{"https://a.example.com", "https://app.example.com", "https://app.example.com:8443"},
		},
		{name: "loopback http with a port", give: []string{"http://localhost:3000"}, want: []string{"http://localhost:3000"}},
		{name: "loopback ipv4", give: []string{"http://127.0.0.1:3000"}, want: []string{"http://127.0.0.1:3000"}},
		{name: "loopback ipv6", give: []string{"http://[::1]:3000"}, want: []string{"http://[::1]:3000"}},
		{name: "a trailing slash is normalised away", give: []string{"https://app.example.com/"}, want: []string{"https://app.example.com"}},
		{name: "surrounding space is trimmed", give: []string{"  https://app.example.com  "}, want: []string{"https://app.example.com"}},

		{name: "plain http off loopback", give: []string{"http://app.example.com"}, wantCode: CodeInvalidFormat},
		{name: "a wildcard", give: []string{"https://*.example.com"}, wantCode: CodeInvalidFormat},
		{name: "a path", give: []string{"https://app.example.com/cb"}, wantCode: CodeInvalidFormat},
		{name: "a query", give: []string{"https://app.example.com?x=1"}, wantCode: CodeInvalidFormat},
		{name: "a fragment", give: []string{"https://app.example.com/#f"}, wantCode: CodeInvalidFormat},
		{name: "a non-http scheme", give: []string{"ftp://app.example.com"}, wantCode: CodeInvalidFormat},
		{name: "not a url", give: []string{"not a url"}, wantCode: CodeInvalidFormat},
		{name: "user info", give: []string{"https://user@app.example.com"}, wantCode: CodeInvalidFormat},
		{name: "an invalid port", give: []string{"https://app.example.com:bad"}, wantCode: CodeInvalidFormat},
		{
			name:     "over the ceiling",
			give:     []string{"https://a.test", "https://b.test", "https://c.test", "https://d.test", "https://e.test", "https://f.test", "https://g.test", "https://h.test", "https://i.test", "https://j.test", "https://k.test"},
			wantCode: CodeTooMany,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := ValidateAllowedOrigins(tt.give)
			if tt.wantCode != "" {
				var field *FieldError
				if !errors.As(err, &field) {
					t.Fatalf("ValidateAllowedOrigins(%q) error = %v, want a *FieldError", tt.give, err)
				}
				if field.Field != "allowed_origins" {
					t.Errorf("field = %q, want allowed_origins", field.Field)
				}
				if field.Code != tt.wantCode {
					t.Errorf("code = %q, want %q", field.Code, tt.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateAllowedOrigins(%q) = %v, want %v", tt.give, err, tt.want)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("ValidateAllowedOrigins(%q) = %q, want %q", tt.give, got, tt.want)
			}
		})
	}
}

func TestAPublicClientHasNoSecretAndKnowsItsOrigins(t *testing.T) {
	t.Parallel()

	client := Client{
		TokenEndpointAuthMethod: AuthMethodNone,
		AllowedOrigins:          []string{"https://app.example.com", "https://admin.example.com"},
	}
	if client.SecretDigest != "" {
		t.Errorf("a public client carries a secret digest: %q", client.SecretDigest)
	}
	if !client.AllowsOrigin("https://app.example.com") {
		t.Error("a registered origin was not allowed")
	}
	if client.AllowsOrigin("https://app.example.com.evil.com") {
		t.Error("a prefix of a registered origin was allowed; origins are matched exactly")
	}
	if client.AllowsOrigin("https://app.example.com/cb") {
		t.Error("a path on a registered origin was allowed; an origin carries no path")
	}
}
