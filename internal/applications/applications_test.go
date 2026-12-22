package applications

import (
	"errors"
	"reflect"
	"testing"

	"github.com/anywaye/identity/internal/platform/id"
)

func TestValidateAllowedRedirectBasesAcceptsOnlyBareOrigins(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		want    []string
		wantErr bool
	}{
		{
			name:  "empty list is a valid no-redirect-bases application",
			input: nil,
			want:  []string{},
		},
		{
			name:  "https origins stay verbatim",
			input: []string{"https://anywaye.com", "https://www.anywaye.com"},
			want:  []string{"https://anywaye.com", "https://www.anywaye.com"},
		},
		{
			name:  "http localhost is allowed for local development",
			input: []string{"http://localhost:3000"},
			want:  []string{"http://localhost:3000"},
		},
		{
			name:  "one trailing slash is normalised away",
			input: []string{"https://kawibot.com/"},
			want:  []string{"https://kawibot.com"},
		},
		{
			name:    "empty entry is refused",
			input:   []string{""},
			wantErr: true,
		},
		{
			name:    "a path is not an origin",
			input:   []string{"https://anywaye.com/callback"},
			wantErr: true,
		},
		{
			name:    "a second slash is not an origin",
			input:   []string{"https://anywaye.com//"},
			wantErr: true,
		},
		{
			name:    "a query is not an origin",
			input:   []string{"https://anywaye.com?x=1"},
			wantErr: true,
		},
		{
			name:    "a fragment is not an origin",
			input:   []string{"https://anywaye.com#top"},
			wantErr: true,
		},
		{
			name:    "userinfo is not an origin",
			input:   []string{"https://user@anywaye.com"},
			wantErr: true,
		},
		{
			name:    "other schemes are refused",
			input:   []string{"ftp://anywaye.com"},
			wantErr: true,
		},
		{
			name:    "a bare host with no scheme is refused",
			input:   []string{"anywaye.com"},
			wantErr: true,
		},
		{
			name:    "one bad entry refuses the whole list",
			input:   []string{"https://anywaye.com", "https://evil.example/callback"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateAllowedRedirectBases(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ValidateAllowedRedirectBases(%q) = %v, want an error", tt.input, got)
				}
				var fe *FieldError
				if !errors.As(err, &fe) || fe.Field != "allowed_redirect_bases" {
					t.Errorf("error = %v, want a FieldError on allowed_redirect_bases", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateAllowedRedirectBases(%q): %v", tt.input, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ValidateAllowedRedirectBases(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestValidateTenantIDAcceptsOnlyARealUUIDOrTheDefault(t *testing.T) {
	const defaultID = "00000000-0000-4000-8000-000000000001"
	other := id.MustNew().String()

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "empty returns zero so CreateInput can resolve the default tenant", input: "", want: (id.UUID{}).String()},
		{name: "the default tenant id", input: defaultID, want: defaultID},
		{name: "another tenant id", input: other, want: other},
		{name: "nil uuid is refused", input: "00000000-0000-0000-0000-000000000000", wantErr: true},
		{name: "a key is not an id", input: "anywaye", wantErr: true},
		{name: "truncated uuid", input: "00000000-0000-4000", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ValidateTenantID(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ValidateTenantID(%q) = %s, want an error", tt.input, got)
				}
				var fe *FieldError
				if !errors.As(err, &fe) || fe.Field != "tenant_id" {
					t.Errorf("error = %v, want a FieldError on tenant_id", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateTenantID(%q): %v", tt.input, err)
			}
			if got.String() != tt.want {
				t.Errorf("ValidateTenantID(%q) = %s, want %s", tt.input, got, tt.want)
			}
		})
	}
}
