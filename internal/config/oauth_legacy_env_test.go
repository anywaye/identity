package config

import (
	"testing"
)

// OAUTH_ALLOWED_REDIRECT_BASES and OAUTH_PROJECTS are gone. A deployment that
// still sets them — with a valid value, a stale value or garbage — boots with
// the same configuration as one that does not: social login resolves
// applications and their allowed_redirect_bases from the applications registry,
// so nothing about these variables may fail startup or widen a redirect.
func TestDeprecatedOAuthEnvVarsAreIgnored(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "stale allow-list and project registry",
			env: map[string]string{
				"OAUTH_ALLOWED_REDIRECT_BASES": "https://anywaye.com,https://kawibot.com",
				"OAUTH_PROJECTS":               `{"kawibot":["https://kawibot.com"]}`,
			},
		},
		{
			name: "malformed allow-list and project registry",
			env: map[string]string{
				"OAUTH_ALLOWED_REDIRECT_BASES": "https://kawibot.com/app, ,ftp://example.com",
				"OAUTH_PROJECTS":               `{"Kawibot": [`,
			},
		},
	}

	baseline, err := Load(lookupFrom(oauthTestEnv()))
	if err != nil {
		t.Fatalf("Load without the deprecated vars: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			env := oauthTestEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			cfg, err := Load(lookupFrom(env))
			if err != nil {
				t.Fatalf("Load with deprecated vars set: %v; they are no longer read", err)
			}
			if cfg.OAuth.RedirectBaseURL != baseline.OAuth.RedirectBaseURL {
				t.Errorf("RedirectBaseURL = %q, want %q", cfg.OAuth.RedirectBaseURL, baseline.OAuth.RedirectBaseURL)
			}
			if !cfg.OAuthEnabled() {
				t.Error("OAuthEnabled = false, want true — the provider configuration must be unchanged")
			}
		})
	}
}
