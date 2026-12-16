//go:build ci_invariant

package ci

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The shell test drives the real callers with stubbed build and cluster
// tools. Running it from here keeps these regressions inside the Go gate.
func TestDeployAndRollbackCallersRespectThePublishGuard(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.CommandContext(t.Context(), filepath.Join(root, "bin", "deploy-callers-test"))
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bin/deploy-callers-test: %v\nOutput:\n%s", err, out)
	}
	for _, want := range []string{
		"deploy --dry-run injects linux/amd64",
		"rollback --dry-run injects linux/amd64",
		"caller --platforms and --host-arch are honored",
		"an explicit wrong architecture is still refused",
		"--wait only waits",
		"without --wait no cluster call is made",
		"all checks passed",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("bin/deploy-callers-test did not report %q, so a check may have been skipped.\nOutput:\n%s", want, out)
		}
	}
}
