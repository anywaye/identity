package oauth

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/platform/id"
)

func TestNewStateWithProjectCarriesTheProjectAndTheBaseInOneSealedValue(t *testing.T) {
	t.Parallel()

	sealed, err := NewStateWithProject("google", "kawibot", "https://kawibot.com")
	if err != nil {
		t.Fatalf("NewStateWithProject: %v", err)
	}
	if !VerifyState("google", sealed, sealed) {
		t.Fatalf("VerifyState rejected the pair it issued: %q", sealed)
	}
	if strings.Count(sealed, StateSeparator) != 1 {
		t.Errorf("state %q has %d separators, want one. The project is inside the sealed "+
			"payload, not a second prefix the callback has to trust.", sealed, strings.Count(sealed, StateSeparator))
	}
	if provider, _, _ := strings.Cut(sealed, StateSeparator); provider != "google" {
		t.Errorf("the state is minted for %q, want google", provider)
	}

	project, base, ok := ProjectBaseFromState(sealed)
	if !ok || project != "kawibot" || base != "https://kawibot.com" {
		t.Errorf("ProjectBaseFromState = %q, %q, %v; want %q, %q, true. The callback "+
			"reads both out of this cookie, never out of the query.",
			project, base, ok, "kawibot", "https://kawibot.com")
	}
}

func TestAProjectStateWithoutARedirectBaseStillCarriesTheProject(t *testing.T) {
	t.Parallel()

	sealed, err := NewStateWithProject("google", "anywaye", "")
	if err != nil {
		t.Fatalf("NewStateWithProject with no base: %v", err)
	}
	project, base, ok := ProjectBaseFromState(sealed)
	if !ok || project != "anywaye" || base != "" {
		t.Errorf("ProjectBaseFromState = %q, %q, %v, want %q, %q, true. An app that "+
			"names a project but not a redirect_base still gets the project checked "+
			"at the callback.", project, base, ok, "anywaye", "")
	}
}

func TestApplicationStateCarriesTheKeyTenantAndBaseInOneSealedValue(t *testing.T) {
	t.Parallel()

	tenantID := id.MustNew()
	sealed, err := NewStateWithApplication("google", "kawibot", tenantID, "https://kawibot.com")
	if err != nil {
		t.Fatalf("NewStateWithApplication: %v", err)
	}
	if !VerifyState("google", sealed, sealed) {
		t.Fatal("VerifyState rejected the state it issued")
	}

	app, gotTenant, base, ok := ApplicationStateFromState(sealed)
	if !ok || app != "kawibot" || gotTenant != tenantID || base != "https://kawibot.com" {
		t.Errorf("ApplicationStateFromState = %q, %s, %q, %v; want %q, %s, %q, true",
			app, gotTenant, base, ok, "kawibot", tenantID, "https://kawibot.com")
	}

	// Tampering with any byte of the application, tenant or base invalidates
	// the whole state: VerifyState compares the sealed token byte-for-byte.
	if VerifyState("google", sealed, sealed+"x") {
		t.Error("VerifyState accepted a modified application state")
	}
}

func TestApplicationStateWithoutABaseStillCarriesTheTenant(t *testing.T) {
	t.Parallel()

	tenantID := id.MustNew()
	sealed, err := NewStateWithApplication("google", "anywaye", tenantID, "")
	if err != nil {
		t.Fatalf("NewStateWithApplication: %v", err)
	}
	app, gotTenant, base, ok := ApplicationStateFromState(sealed)
	if !ok || app != "anywaye" || gotTenant != tenantID || base != "" {
		t.Errorf("ApplicationStateFromState = %q, %s, %q, %v; want anywaye, %s, empty base, true",
			app, gotTenant, base, ok, tenantID)
	}
}

func TestProjectBaseFromStateLeavesTheOlderStateShapesAlone(t *testing.T) {
	t.Parallel()

	bare, err := NewState("google")
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	withBase, err := NewStateWithBase("google", "https://kawibot.com")
	if err != nil {
		t.Fatalf("NewStateWithBase: %v", err)
	}

	for name, tc := range map[string]struct {
		state       string
		wantProject string
		wantBase    string
	}{
		"a bare state from before bases were carried": {state: bare},
		"a base-bearing state from the old helper":    {state: withBase, wantBase: "https://kawibot.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			project, base, ok := ProjectBaseFromState(tc.state)
			if !ok || project != tc.wantProject || base != tc.wantBase {
				t.Errorf("ProjectBaseFromState(%q) = %q, %q, %v; want %q, %q, true. "+
					"The no-project path must be byte-for-byte unchanged.",
					tc.state, project, base, ok, tc.wantProject, tc.wantBase)
			}
		})
	}
}

func TestBaseFromStateDoesNotMistakeAProjectStateForABaseOnlyState(t *testing.T) {
	t.Parallel()

	sealed, err := NewStateWithProject("google", "kawibot", "https://kawibot.com")
	if err != nil {
		t.Fatalf("NewStateWithProject: %v", err)
	}
	if base, ok := BaseFromState(sealed); ok || base != "" {
		t.Errorf("BaseFromState(project state) = %q, %v, want empty and false. A "+
			"project-bearing state carries its base through ProjectBaseFromState; "+
			"treating its length prefix as an origin would send the code to garbage.", base, ok)
	}
}

func TestProjectBaseFromStateRefusesEverythingItDidNotMint(t *testing.T) {
	t.Parallel()

	for name, value := range map[string]string{
		"nothing":                       "",
		"a provider prefix":             "google.",
		"no separator":                  "no-separator-here",
		"a state with two separators":   "google.x.y",
		"a token that is not base64url": "google.not!base64",
		"a project marker with no length byte": func() string {
			payload := make([]byte, stateBytes+1)
			payload[stateBytes] = stateProjectMarker
			return "google." + base64.RawURLEncoding.EncodeToString(payload)
		}(),
		"a project length that runs past the payload": func() string {
			payload := make([]byte, stateBytes+2)
			payload[stateBytes] = stateProjectMarker
			payload[stateBytes+1] = 200
			payload = append(payload, []byte("kawibot")...)
			return "google." + base64.RawURLEncoding.EncodeToString(payload)
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if project, base, ok := ProjectBaseFromState(value); ok || project != "" || base != "" {
				t.Errorf("ProjectBaseFromState(%q) = %q, %q, %v, want empty and false. "+
					"Bytes that did not come from NewStateWithProject must not become "+
					"a project or a redirect origin.", value, project, base, ok)
			}
		})
	}
}

func TestVerifyStateStillRefusesAProjectOrBaseChangedByAnAttacker(t *testing.T) {
	t.Parallel()

	sealed, err := NewStateWithProject("google", "kawibot", "https://kawibot.com")
	if err != nil {
		t.Fatalf("NewStateWithProject: %v", err)
	}

	for name, other := range map[string]string{
		"a different project":     mustProjectState(t, "google", "anywaye", "https://kawibot.com"),
		"a different base":        mustProjectState(t, "google", "kawibot", "https://evil.com"),
		"no base at all":          mustProjectState(t, "google", "kawibot", ""),
		"one extra byte appended": sealed + "x",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if VerifyState("google", sealed, other) || VerifyState("google", other, sealed) {
				t.Errorf("VerifyState accepted a state whose project or base differed (%q vs %q). "+
					"It must keep comparing the exact bytes the service issued.", sealed, other)
			}
		})
	}
}

func TestNewStateWithProjectRefusesAnUnencodableProject(t *testing.T) {
	t.Parallel()

	for name, project := range map[string]string{
		"empty":    "",
		"too long": strings.Repeat("a", 256),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewStateWithProject("google", project, "https://kawibot.com"); err == nil {
				t.Errorf("NewStateWithProject with a %s project succeeded. The length byte "+
					"in the payload cannot encode it, so refusing is the only honest answer.", name)
			}
		})
	}
}

func mustProjectState(t *testing.T, provider, project, base string) string {
	t.Helper()
	sealed, err := NewStateWithProject(provider, project, base)
	if err != nil {
		t.Fatalf("NewStateWithProject(%q, %q, %q): %v", provider, project, base, err)
	}
	return sealed
}
