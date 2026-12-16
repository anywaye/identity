//go:build ci_env

// The SIGTERM path boots the real binary as a child process. With no explicit
// OTEL settings the child's default telemetry endpoint is the compose network's
// otel-collector host, so the 5s flush budget overlaps this test's 5s exit
// deadline and the child exits at the boundary. That is a property of the
// environment, not of the drain, so it belongs to the CI-only environment tier
// (bin/ci-invariant), where that host resolves. It is compiled there, not
// silently skipped.
package main

import (
	"bufio"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestMainHandlesSIGTERM(t *testing.T) {
	if os.Getenv("IDENTITY_TEST_CHILD") == "1" {
		main()
		os.Exit(0)
	}

	port := freePort(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMainHandlesSIGTERM$")
	cmd.Env = append(os.Environ(),
		"IDENTITY_TEST_CHILD=1",
		"PORT="+port,
		"LOG_LEVEL=info",
		"SIGNUP_SIGNING_KEY=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY",
	)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("StderrPipe(): %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the child: %v", err)
	}

	lines := make(chan string, 64)
	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()

	waitForLine(t, lines, "listening")

	if code, body := mustGet(t, "http://127.0.0.1:"+port+"/healthz"); code != http.StatusOK || body != `{"status":"ok"}` {
		t.Fatalf("child GET /healthz = %d %s, want 200 {\"status\":\"ok\"}", code, body)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("sending SIGTERM: %v", err)
	}

	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()

	select {
	case err := <-waitErr:
		if err != nil {
			t.Fatalf("child exited with %v, want a clean exit after SIGTERM", err)
		}
	case <-time.After(testTimeout):
		_ = cmd.Process.Kill()
		t.Fatal("child did not exit within 5s of SIGTERM")
	}

	assertNotListening(t, "127.0.0.1:"+port)
}
