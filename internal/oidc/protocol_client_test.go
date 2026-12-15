package oidc

import (
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func TestProtocolClientAuthMethodTracksTheRegistration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		method     string
		wantMethod oidc.AuthMethod
		wantType   op.ApplicationType
	}{
		{
			name:       "confidential client keeps basic auth",
			method:     AuthMethodBasic,
			wantMethod: oidc.AuthMethodBasic,
			wantType:   op.ApplicationTypeWeb,
		},
		{
			name:       "public client authenticates with PKCE alone",
			method:     AuthMethodNone,
			wantMethod: oidc.AuthMethodNone,
			wantType:   op.ApplicationTypeNative,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := protocolClient{
				client:    Client{ClientID: "a-client-id", TokenEndpointAuthMethod: tt.method},
				loginBase: PathLogin,
			}
			if got := client.AuthMethod(); got != tt.wantMethod {
				t.Errorf("AuthMethod() = %q, want %q", got, tt.wantMethod)
			}
			if got := client.ApplicationType(); got != tt.wantType {
				t.Errorf("ApplicationType() = %v, want %v", got, tt.wantType)
			}
			if got := client.LoginURL("a-request-id"); got != PathLogin+"/a-request-id" {
				t.Errorf("LoginURL = %q; the login hop must stay on this origin", got)
			}
		})
	}
}
