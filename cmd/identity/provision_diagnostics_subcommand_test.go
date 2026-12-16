package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTheProvisionDiagnosticsSubcommandIsSelectedByArgumentAndArgvZero(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"the provision subcommand", []string{"/app/service", "provision-diagnostics"}, commandProvisionDiagnostics},
		{"a bare provision subcommand", []string{"provision-diagnostics"}, commandProvisionDiagnostics},
		{"a bare argv zero", []string{"/app/bin/provision-diagnostics"}, commandProvisionDiagnostics},
		{"no arguments is still the server", []string{"/app/service"}, commandServe},
		{"migrate is unchanged", []string{"/app/service", "migrate"}, commandMigrate},
		{"provision-boax is unchanged", []string{"/app/service", "provision-boax"}, commandProvisionBOAX},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := subcommand(test.args)
			if err != nil {
				t.Fatalf("subcommand(%q): %v", test.args, err)
			}
			if got != test.want {
				t.Fatalf("subcommand(%q) = %q, want %q", test.args, got, test.want)
			}
		})
	}
}

func TestProvisionDiagnosticsWithNoInjectedSecretIsADisabledNoOp(t *testing.T) {
	var out bytes.Buffer
	err := runProvisionDiagnostics(context.Background(), func(string) string { return "" }, &out)
	if err != nil {
		t.Fatalf("no secret must be a supported absence, got %v", err)
	}
	if !strings.Contains(out.String(), "disabled") {
		t.Fatalf("a disabled run said nothing: %q", out.String())
	}
	if lines := strings.Count(strings.TrimSpace(out.String()), "\n") + 1; lines != 1 {
		t.Errorf("a disabled run printed %d lines, want one: %q", lines, out.String())
	}
}

func TestProvisionDiagnosticsRefusesAMissingOwningAccountBeforeOpeningTheDatabase(t *testing.T) {
	lookup := func(name string) string {
		if name == "DIAGNOSTICS_CLIENT_SECRET" {
			return "an-injected-secret-of-at-least-32-bytes"
		}
		return ""
	}
	var out bytes.Buffer
	err := runProvisionDiagnostics(context.Background(), lookup, &out)
	if err == nil || !strings.Contains(err.Error(), "DIAGNOSTICS_CLIENT_ACCOUNT_ID") {
		t.Fatalf("a missing account id = %v, want an error naming DIAGNOSTICS_CLIENT_ACCOUNT_ID", err)
	}
}

func TestProvisionDiagnosticsRefusesAMissingCreatorBeforeOpeningTheDatabase(t *testing.T) {
	lookup := func(name string) string {
		switch name {
		case "DIAGNOSTICS_CLIENT_SECRET":
			return "an-injected-secret-of-at-least-32-bytes"
		case "DIAGNOSTICS_CLIENT_ACCOUNT_ID":
			return "3f1a2c8e-1b2c-4d3e-8f40-9a1b2c3d4e5f"
		}
		return ""
	}
	var out bytes.Buffer
	err := runProvisionDiagnostics(context.Background(), lookup, &out)
	if err == nil || !strings.Contains(err.Error(), "DIAGNOSTICS_CLIENT_CREATED_BY") {
		t.Fatalf("a missing creator = %v, want an error naming DIAGNOSTICS_CLIENT_CREATED_BY", err)
	}
}

func TestProvisionDiagnosticsNeverEchoesTheInjectedSecret(t *testing.T) {
	const secret = "a-distinctive-injected-secret-value"
	lookup := func(name string) string {
		if name == "DIAGNOSTICS_CLIENT_SECRET" {
			return secret
		}
		return ""
	}
	var out bytes.Buffer
	err := runProvisionDiagnostics(context.Background(), lookup, &out)
	if err == nil {
		t.Fatal("a provision with no owning account should fail, not succeed")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(out.String(), secret) {
		t.Fatalf("the injected secret reached an error or the output: %v / %q", err, out.String())
	}
}
