//go:build ci_invariant

package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// publishDryRun runs the publisher with its build tools stubbed out. Every
// case passes --dry-run, so no image or chart is built or pushed. The stubs
// exist so the cases that ought to succeed get as far as the platform
// decision instead of dying on a tool that is not on this machine.
func publishDryRun(t *testing.T, script string, args ...string) (string, error) {
	t.Helper()

	stubs := t.TempDir()
	for name, body := range map[string]string{
		"docker": "#!/bin/sh\nexit 0\n",
		"helm":   "#!/bin/sh\nif [ \"$1\" = version ]; then echo v4.3.0; fi\nexit 0\n",
	} {
		path := filepath.Join(stubs, name)
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatalf("writing stub %s: %v", name, err)
		}
	}

	cmd := exec.CommandContext(t.Context(), script, append([]string{"--dry-run", "--tag", "0.0.0"}, args...)...)
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestPublishRefusesAnArchitectureNobodyChose(t *testing.T) {
	script := filepath.Join(repoRoot(t), "bin", "publish")

	tests := []struct {
		name    string
		args    []string
		refused bool
		mustSay []string
		mustNot []string
	}{
		{
			name:    "no platforms given",
			refused: true,
			mustSay: []string{
				"no --platforms given",
				"--platforms linux/amd64",
				"--host-arch",
				"ImagePullBackOff",
			},
			mustNot: []string{"would run (bounded 600s): docker build"},
		},
		{
			name:    "explicit platform that is not the prod arch",
			args:    []string{"--platforms", "linux/arm64"},
			refused: true,
			mustSay: []string{"does not include linux/amd64", "--host-arch"},
			mustNot: []string{"would run (bounded 600s): docker build"},
		},
		{
			name:    "host arch combined with an explicit platform",
			args:    []string{"--host-arch", "--platforms", "linux/amd64"},
			refused: true,
			mustSay: []string{"mutually exclusive"},
			mustNot: []string{"would run (bounded 600s): docker build"},
		},
		{
			name:    "prod single arch",
			args:    []string{"--platforms", "linux/amd64"},
			mustSay: []string{"publish: platforms: linux/amd64", "--platform linux/amd64", "would run (bounded 600s): docker build"},
			mustNot: []string{"host-arch build"},
		},
		{
			name:    "prod multi arch",
			args:    []string{"--platforms", "linux/amd64,linux/arm64"},
			mustSay: []string{"--platform linux/amd64,linux/arm64", "docker buildx build"},
			mustNot: []string{"host-arch build"},
		},
		{
			name:    "explicit host arch",
			args:    []string{"--host-arch"},
			mustSay: []string{"host-arch build", "NOT deployable to the prod k3s cluster", "would run (bounded 600s): docker build"},
			mustNot: []string{"--platform linux/amd64"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := publishDryRun(t, script, tc.args...)
			if tc.refused && err == nil {
				t.Fatalf("bin/publish --dry-run %v succeeded; the guard did not fire.\nOutput:\n%s", tc.args, out)
			}
			if !tc.refused && err != nil {
				t.Fatalf("bin/publish --dry-run %v failed: %v\nOutput:\n%s", tc.args, err, out)
			}
			for _, want := range tc.mustSay {
				if !strings.Contains(out, want) {
					t.Errorf("output does not contain %q.\nOutput:\n%s", want, out)
				}
			}
			for _, forbidden := range tc.mustNot {
				if strings.Contains(out, forbidden) {
					t.Errorf("output contains %q, which must not appear in this case.\nOutput:\n%s", forbidden, out)
				}
			}
			if strings.Contains(out, "publish: running") {
				t.Errorf("the dry-run executed a real command (publish: running present).\nOutput:\n%s", out)
			}
		})
	}
}

// A check that still fires after its guard is removed is checking something
// else. Cut the delimited block out of a copy and confirm the refusal this
// file asserts is genuinely the guard's: with the guard gone the publisher
// must get past the guard's own message and fall through to the later
// platform refusal, which then holds the line on its own.
func TestThePlatformRefusalComesFromTheGuardItself(t *testing.T) {
	const begin = "# BEGIN PROD PLATFORM GUARD\n"
	const end = "# END PROD PLATFORM GUARD\n"

	src := readRepoFile(t, "bin/publish")
	start := strings.Index(src, begin)
	stop := strings.Index(src, end)
	if start < 0 || stop < 0 || stop <= start {
		t.Fatal("bin/publish has no delimited platform guard, so this negative control cannot cut it out")
	}

	mutated := filepath.Join(t.TempDir(), "publish")
	body := src[:start] + src[stop+len(end):]
	if err := os.WriteFile(mutated, []byte(body), 0o755); err != nil {
		t.Fatalf("writing the guardless publisher: %v", err)
	}

	out, err := publishDryRun(t, mutated)
	if err == nil {
		t.Fatalf("the guardless publisher accepted an unchosen platform; there is no fallback holding the line.\nOutput:\n%s", out)
	}
	if strings.Contains(out, "no --platforms given") {
		t.Errorf("the guard's own refusal survives removing the guard, so the assertion above is comparing against the wrong line.\nOutput:\n%s", out)
	}
	// 2eeef94 routed the dry-run through the shared ghcr-login helper, so
	// the line proving execution got past auth is its dry-run notice, not
	// the old "would check auth" one. Both halves of the control matter:
	// reaching the helper shows only the guard was removed, and reaching
	// the fallback refusal shows the refusal is held by that fallback once
	// the guard is gone — not by a step that still fires regardless.
	const loginLine = "publish: dry-run: would use the shared ghcr-login helper (existing gh session; no PAT in chat or argv)"
	if !strings.Contains(out, loginLine) {
		t.Errorf("the guardless publisher failed before reaching the ghcr-login dry-run decision, so this control proves nothing.\nOutput:\n%s", out)
	}
	if !strings.Contains(out, "publish: no platform was resolved") {
		t.Errorf("the guardless publisher did not reach the fallback platform refusal, so the refusal above is not the one holding the line with the guard removed.\nOutput:\n%s", out)
	}
}

func TestPublishHelpNamesTheGuardAndOnlyPrintsHelp(t *testing.T) {
	script := filepath.Join(repoRoot(t), "bin", "publish")
	out, err := exec.CommandContext(t.Context(), script, "--help").Output()
	if err != nil {
		t.Fatalf("bin/publish --help: %v", err)
	}
	help := string(out)
	for _, want := range []string{"--platforms", "--host-arch", "prod k3s cluster", "REFUSES"} {
		if !strings.Contains(help, want) {
			t.Errorf("--help does not say %q, so an operator cannot find the guard from the flag they tried.\nOutput:\n%s", want, help)
		}
	}
	if strings.Contains(help, "set -euo pipefail") {
		t.Error("--help dumps the publisher's source rather than its help text; the guard is buried in 600 lines")
	}
	if n := len(strings.Split(strings.TrimSpace(help), "\n")); n > 80 {
		t.Errorf("--help printed %d lines; it is not a help page", n)
	}
}

func TestTheReleasePathPinsTheProdArchitecture(t *testing.T) {
	src := readRepoFile(t, "bin/release")
	want := `run_or_print "$PUBLISH" --service-dir "$REPO" --tag "$VERSION" --platforms linux/amd64`
	if !strings.Contains(src, want) {
		t.Errorf("bin/release does not pass --platforms linux/amd64 to the publisher.\n" +
			"The release is the path that puts an image into prod; leaving it with an unchosen architecture is the exact defect this guard exists to prevent.")
	}
}
