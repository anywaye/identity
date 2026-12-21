package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestAllowedRedirectBasesDefaultToTheConfiguredBaseOrigin(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		base string
		want []string
	}{
		"plain origin": {
			base: "https://identity.anywaye.com",
			want: []string{"https://identity.anywaye.com"},
		},
		"origin with a port": {
			base: "http://localhost:8080",
			want: []string{"http://localhost:8080"},
		},
		"legacy base with a path prefix contributes only its origin": {
			base: "https://identity.test/identity",
			want: []string{"https://identity.test"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env := oauthTestEnv()
			env[OAuthRedirectBaseURLVar] = tc.base
			delete(env, OAuthAllowedRedirectBasesVar)

			cfg, err := Load(lookupFrom(env))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !reflect.DeepEqual(cfg.OAuth.AllowedRedirectBases, tc.want) {
				t.Errorf("AllowedRedirectBases = %v, want %v. An unset variable must inherit "+
					"the existing base so current deployments are unchanged.", cfg.OAuth.AllowedRedirectBases, tc.want)
			}
		})
	}
}

func TestAllowedRedirectBasesAreParsedInOrder(t *testing.T) {
	t.Parallel()

	env := oauthTestEnv()
	env[OAuthAllowedRedirectBasesVar] = "https://anywaye.com, https://www.anywaye.com/,https://kawibot.com,https://www.kawibot.com"

	cfg, err := Load(lookupFrom(env))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{
		"https://anywaye.com",
		"https://www.anywaye.com",
		"https://kawibot.com",
		"https://www.kawibot.com",
	}
	if !reflect.DeepEqual(cfg.OAuth.AllowedRedirectBases, want) {
		t.Errorf("AllowedRedirectBases = %v, want %v: entries are matched exactly at request "+
			"time, so a trailing slash has to be trimmed when they are read, not guessed later.",
			cfg.OAuth.AllowedRedirectBases, want)
	}
}

func TestAnAllowedRedirectBaseMustBeAnOrigin(t *testing.T) {
	t.Parallel()

	for name, value := range map[string]string{
		"a path":                   "https://kawibot.com/app",
		"a query":                  "https://kawibot.com/?x=1",
		"a fragment":               "https://kawibot.com/# frag",
		"two trailing slashes":     "https://kawibot.com//",
		"an empty entry":           "https://anywaye.com,,https://kawibot.com",
		"only commas":              " , ",
		"no scheme":                "kawibot.com",
		"a scheme that is not web": "ftp://kawibot.com",
		"userinfo":                 "https://user@kawibot.com",
		"a bare slash":             "/",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env := oauthTestEnv()
			env[OAuthAllowedRedirectBasesVar] = value

			_, err := Load(lookupFrom(env))
			if !errors.Is(err, ErrInvalidOAuth) {
				t.Fatalf("Load with %q = %v, want errors.Is(_, ErrInvalidOAuth). A present-but-"+
					"invalid allow-list entry must fail startup rather than be ignored, or a "+
					"typo would silently close the origin it was meant to open.", value, err)
			}
			if !strings.Contains(err.Error(), OAuthAllowedRedirectBasesVar) {
				t.Errorf("the refusal %q does not name %s, so an operator cannot find the "+
					"variable that needs fixing", err, OAuthAllowedRedirectBasesVar)
			}
		})
	}
}

func TestAllowedRedirectBasesAreReadWithoutAProvider(t *testing.T) {
	t.Parallel()

	env := oauthTestEnv()
	for key := range env {
		if strings.HasPrefix(key, "OAUTH_GOOGLE_") || strings.HasPrefix(key, "OAUTH_GITHUB_") ||
			strings.HasPrefix(key, "OAUTH_MICROSOFT_") {
			delete(env, key)
		}
	}
	env[OAuthAllowedRedirectBasesVar] = "https://kawibot.com"
	delete(env, OAuthRedirectBaseURLVar)
	delete(env, OAuthEncryptionKeyVar)

	cfg, err := Load(lookupFrom(env))
	if err != nil {
		t.Fatalf("Load with no provider configured: %v", err)
	}
	want := []string{"https://kawibot.com"}
	if !reflect.DeepEqual(cfg.OAuth.AllowedRedirectBases, want) {
		t.Errorf("AllowedRedirectBases = %v, want %v. Validation belongs to the variable, "+
			"not to whether this deployment happens to offer social login.",
			cfg.OAuth.AllowedRedirectBases, want)
	}
}
