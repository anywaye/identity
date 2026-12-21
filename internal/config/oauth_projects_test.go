package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// projectEnv is an otherwise complete OAuth configuration with the global
// allow-list left at the single inherited origin, so a project registry cannot
// accidentally be tested through the old path.
func projectEnv() map[string]string {
	env := oauthTestEnv()
	delete(env, OAuthAllowedRedirectBasesVar)
	return env
}

func TestOAuthProjectsAreParsedPerProject(t *testing.T) {
	t.Parallel()

	env := projectEnv()
	env[OAuthProjectsVar] = `{
		"kawibot": ["https://kawibot.com", "https://www.kawibot.com/"],
		"anywaye": ["https://anywaye.com", "https://www.anywaye.com"]
	}`

	cfg, err := Load(lookupFrom(env))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	want := map[string][]string{
		"kawibot": {"https://kawibot.com", "https://www.kawibot.com"},
		"anywaye": {"https://anywaye.com", "https://www.anywaye.com"},
	}
	if !reflect.DeepEqual(cfg.OAuth.Projects, want) {
		t.Errorf("OAuth.Projects = %v, want %v. A trailing slash is tolerated on an "+
			"origin when the list is read, not guessed at request time.", cfg.OAuth.Projects, want)
	}

	// The project registry must not widen the global list: a request with no
	// project still has exactly the origin it had before this variable existed.
	global := []string{"https://identity.anywaye.com"}
	if !reflect.DeepEqual(cfg.OAuth.AllowedRedirectBases, global) {
		t.Errorf("AllowedRedirectBases = %v, want %v. A per-project registry is not "+
			"a second global allow-list.", cfg.OAuth.AllowedRedirectBases, global)
	}
}

func TestOAuthProjectsAbsentOrEmptyChangesNothing(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"unset": "",
		"empty": "   ",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env := projectEnv()
			if raw != "" {
				env[OAuthProjectsVar] = raw
			}
			cfg, err := Load(lookupFrom(env))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if len(cfg.OAuth.Projects) != 0 {
				t.Errorf("OAuth.Projects = %v, want empty. An unset variable is a "+
					"supported state with today's behaviour.", cfg.OAuth.Projects)
			}
			want := []string{"https://identity.anywaye.com"}
			if !reflect.DeepEqual(cfg.OAuth.AllowedRedirectBases, want) {
				t.Errorf("AllowedRedirectBases = %v, want %v", cfg.OAuth.AllowedRedirectBases, want)
			}
		})
	}
}

func TestAnEmptyOAuthProjectsObjectIsAValidEmptyRegistry(t *testing.T) {
	t.Parallel()

	env := projectEnv()
	env[OAuthProjectsVar] = `{}`
	cfg, err := Load(lookupFrom(env))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.OAuth.Projects) != 0 {
		t.Errorf("OAuth.Projects = %v, want empty", cfg.OAuth.Projects)
	}
}

func TestInvalidOAuthProjectsFailStartupNamingTheVariable(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"malformed JSON":                      `{"kawibot": [`,
		"trailing garbage":                    `{"kawibot": []} nope`,
		"an array":                            `["https://kawibot.com"]`,
		"a string":                            `"kawibot"`,
		"a number":                            `42`,
		"null":                                `null`,
		"an empty key":                        `{"": ["https://kawibot.com"]}`,
		"an uppercase key":                    `{"Kawibot": ["https://kawibot.com"]}`,
		"a key with a space":                  `{"kawi bot": ["https://kawibot.com"]}`,
		"a key with a slash":                  `{"kawi/bot": ["https://kawibot.com"]}`,
		"a key with a dot":                    `{"kawi.bot": ["https://kawibot.com"]}`,
		"a key starting with a dash":          `{"-kawibot": ["https://kawibot.com"]}`,
		"a non-string origin":                 `{"kawibot": [42]}`,
		"an empty origin":                     `{"kawibot": [""]}`,
		"an origin with a path":               `{"kawibot": ["https://kawibot.com/app"]}`,
		"an origin with a query":              `{"kawibot": ["https://kawibot.com/?x=1"]}`,
		"an origin with userinfo":             `{"kawibot": ["https://u@kawibot.com"]}`,
		"an origin with a bad scheme":         `{"kawibot": ["ftp://kawibot.com"]}`,
		"two trailing slashes":                `{"kawibot": ["https://kawibot.com//"]}`,
		"an empty list":                       `{"kawibot": []}`,
		"an empty list after a valid project": `{"anywaye": ["https://anywaye.com"], "kawibot": []}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env := projectEnv()
			env[OAuthProjectsVar] = raw

			_, err := Load(lookupFrom(env))
			if !errors.Is(err, ErrInvalidOAuth) {
				t.Fatalf("Load with %s=%s = %v, want errors.Is(_, ErrInvalidOAuth). "+
					"A present-but-invalid registry must fail startup rather than silently "+
					"drop a project and redirect its users to the wrong origin.",
					OAuthProjectsVar, raw, err)
			}
			if !strings.Contains(err.Error(), OAuthProjectsVar) {
				t.Errorf("the refusal %q does not name %s, so an operator cannot "+
					"find the variable that needs fixing", err, OAuthProjectsVar)
			}
		})
	}
}

func TestOAuthProjectsAreReadWithoutAProvider(t *testing.T) {
	t.Parallel()

	env := projectEnv()
	for key := range env {
		if strings.HasPrefix(key, "OAUTH_GOOGLE_") || strings.HasPrefix(key, "OAUTH_GITHUB_") ||
			strings.HasPrefix(key, "OAUTH_MICROSOFT_") {
			delete(env, key)
		}
	}
	delete(env, OAuthRedirectBaseURLVar)
	delete(env, OAuthEncryptionKeyVar)
	env[OAuthProjectsVar] = `{"kawibot": ["https://kawibot.com"]}`

	cfg, err := Load(lookupFrom(env))
	if err != nil {
		t.Fatalf("Load with no provider configured: %v", err)
	}
	want := map[string][]string{"kawibot": {"https://kawibot.com"}}
	if !reflect.DeepEqual(cfg.OAuth.Projects, want) {
		t.Errorf("OAuth.Projects = %v, want %v. Validation belongs to the variable, "+
			"not to whether this deployment offers social login.", cfg.OAuth.Projects, want)
	}
}
