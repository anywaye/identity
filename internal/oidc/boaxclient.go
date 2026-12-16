package oidc

import (
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/id"
)

// BoaxClientID is the fixed client id of the machine identity BOAX authenticates
// as. It is a declared constant, not a generated value: BOAX's config carries it
// as servicePrincipalId, and a generated id would make every deploy a new
// registration.
const BoaxClientID = "boax"

// boaxClientName is the row's display name. The one-live-name-per-account index
// means a second principal in the owning account cannot quietly claim the same
// name.
const boaxClientName = "BOAX tunnels"

// The BOAX names stay as aliases: callers outside this package match on them
// with errors.Is, and the underlying refusals are shared with every other
// declared client now.
var (
	ErrBoaxClientDisabled           = ErrDeclaredClientDisabled
	ErrBoaxClientInvalid            = ErrDeclaredClientInvalid
	ErrBoaxClientInactive           = ErrDeclaredClientInactive
	ErrBoaxClientAttributesMismatch = ErrDeclaredClientAttributesMismatch
)

// BoaxClientSpec is the declared configuration of the BOAX machine identity.
// Only the secret and the two owning ids come from the deployment.
type BoaxClientSpec = DeclaredClientSpec

// BoaxClientStore is the slice of Store the BOAX provisioner needs.
type BoaxClientStore = DeclaredClientStore

// BoaxClientProvisioner keeps the old type name for callers that hold it.
type BoaxClientProvisioner = DeclaredClientProvisioner

// DefaultBoaxClientSpec fills the declared contract around an injected secret.
func DefaultBoaxClientSpec(accountID, createdBy id.UUID, secret string) BoaxClientSpec {
	return BoaxClientSpec{AccountID: accountID, CreatedBy: createdBy, Secret: secret}
}

// boaxDeclaredClient is the declaration, not state: a fresh value per call so
// a caller cannot mutate the scopes or audiences another provisioner will use.
func boaxDeclaredClient() DeclaredClient {
	return DeclaredClient{
		ClientID:  BoaxClientID,
		Name:      boaxClientName,
		Scopes:    []string{ScopeTunnelsWrite},
		Audiences: []string{AudienceBoax, AudienceBoaxSession},
	}
}

func NewBoaxClientProvisioner(
	uow UnitOfWork,
	store BoaxClientStore,
	events EventAppender,
	clk clock.Clock,
) *DeclaredClientProvisioner {
	return NewDeclaredClientProvisioner(boaxDeclaredClient(), uow, store, events, clk)
}
