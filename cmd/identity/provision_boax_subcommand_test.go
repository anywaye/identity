package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestTheProvisionBOAXSubcommandIsSelectedByArgument(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"the provision subcommand", []string{"/app/service", "provision-boax"}, commandProvisionBOAX},
		{"a bare provision subcommand", []string{"provision-boax"}, commandProvisionBOAX},
		{"no arguments is still the server", []string{"/app/service"}, commandServe},
		{"migrate is unchanged", []string{"/app/service", "migrate"}, commandMigrate},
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

func TestProvisionBOAXWithNoInjectedSecretIsADisabledNoOp(t *testing.T) {
	var out bytes.Buffer
	err := runProvisionBOAX(context.Background(), func(string) string { return "" }, &out)
	if err != nil {
		t.Fatalf("no secret must be a supported absence, got %v", err)
	}
	if !strings.Contains(out.String(), "disabled") {
		t.Fatalf("a disabled run said nothing: %q", out.String())
	}
}

func TestProvisionBOAXRefusesAMissingOwningAccountBeforeOpeningTheDatabase(t *testing.T) {
	lookup := func(name string) string {
		if name == "BOAX_CLIENT_SECRET" {
			return "an-injected-secret-of-at-least-32-bytes"
		}
		return ""
	}
	var out bytes.Buffer
	err := runProvisionBOAX(context.Background(), lookup, &out)
	if err == nil || !strings.Contains(err.Error(), "BOAX_CLIENT_ACCOUNT_ID") {
		t.Fatalf("a missing account id = %v, want an error naming BOAX_CLIENT_ACCOUNT_ID", err)
	}
}

func TestProvisionBOAXRefusesAMissingCreatorBeforeOpeningTheDatabase(t *testing.T) {
	lookup := func(name string) string {
		switch name {
		case "BOAX_CLIENT_SECRET":
			return "an-injected-secret-of-at-least-32-bytes"
		case "BOAX_CLIENT_ACCOUNT_ID":
			return "3f1a2c8e-1b2c-4d3e-8f40-9a1b2c3d4e5f"
		}
		return ""
	}
	var out bytes.Buffer
	err := runProvisionBOAX(context.Background(), lookup, &out)
	if err == nil || !strings.Contains(err.Error(), "BOAX_CLIENT_CREATED_BY") {
		t.Fatalf("a missing creator = %v, want an error naming BOAX_CLIENT_CREATED_BY", err)
	}
}
