package oidc

import (
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/id"
)

// DiagnosticsClientID is the fixed client id of the machine identity the
// investigation harness authenticates as. Like BoaxClientID it is a declared
// constant: a generated id would make every deploy a new registration and
// leave the previous credential live.
const DiagnosticsClientID = "diagnostics"

// diagnosticsClientName is the row's display name. The one-live-name-per-account
// index means a second principal in the owning account cannot quietly claim it.
const diagnosticsClientName = "Diagnostics investigations"

// The diagnostics names are aliases of the shared refusals for the same reason
// the BOAX ones are: callers match with errors.Is, and there is one provisioner
// whose decisions must not drift between the two clients.
var (
	ErrDiagnosticsClientDisabled           = ErrDeclaredClientDisabled
	ErrDiagnosticsClientInvalid            = ErrDeclaredClientInvalid
	ErrDiagnosticsClientInactive           = ErrDeclaredClientInactive
	ErrDiagnosticsClientAttributesMismatch = ErrDeclaredClientAttributesMismatch
)

// DiagnosticsClientSpec is the declared configuration of the diagnostics
// service principal. Only the secret and the two owning ids come from the
// deployment; the scope and audience are fixed below.
type DiagnosticsClientSpec = DeclaredClientSpec

// DiagnosticsClientStore is the slice of Store the provisioner needs.
type DiagnosticsClientStore = DeclaredClientStore

// DiagnosticsClientProvisioner keeps the parallel name for callers that hold it.
type DiagnosticsClientProvisioner = DeclaredClientProvisioner

// DefaultDiagnosticsClientSpec fills the declared contract around a secret.
func DefaultDiagnosticsClientSpec(accountID, createdBy id.UUID, secret string) DiagnosticsClientSpec {
	return DiagnosticsClientSpec{AccountID: accountID, CreatedBy: createdBy, Secret: secret}
}

// diagnosticsDeclaredClient is the whole contract: one read-only,
// account-bound scope and one resource audience. It is a function rather than a
// variable so no caller can mutate the declaration another deploy relies on.
func diagnosticsDeclaredClient() DeclaredClient {
	return DeclaredClient{
		ClientID:  DiagnosticsClientID,
		Name:      diagnosticsClientName,
		Scopes:    []string{ScopeDiagnosticsRead},
		Audiences: []string{AudienceHarness},
	}
}

func NewDiagnosticsClientProvisioner(
	uow UnitOfWork,
	store DiagnosticsClientStore,
	events EventAppender,
	clk clock.Clock,
) *DeclaredClientProvisioner {
	return NewDeclaredClientProvisioner(diagnosticsDeclaredClient(), uow, store, events, clk)
}
