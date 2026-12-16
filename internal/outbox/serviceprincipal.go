package outbox

import (
	"time"

	"github.com/anywaye/identity/internal/platform/id"
)

const (
	EventServicePrincipalCreated = "identity.service_principal.created"
	EventServicePrincipalRevoked = "identity.service_principal.revoked"
	EventServicePrincipalRotated = "identity.service_principal.rotated"

	EventServicePrincipalTokenMinted = "identity.service_principal.token_minted"
)

// NewServicePrincipalCreated announces a new non-human identity. The secret is
// not here: every event reaches every subscriber, and the raw value exists only
// in the 201 response that created the principal.
func NewServicePrincipalCreated(
	now time.Time, rowID, accountID id.UUID, clientID string,
	scopes, audiences []string, createdBy id.UUID,
) (Envelope, error) {
	return newSubjectEvent(now, EventServicePrincipalCreated, rowID.String(), struct {
		ClientID  string   `json:"client_id"`
		AccountID string   `json:"account_id"`
		Scopes    []string `json:"scopes"`
		Audiences []string `json:"audiences"`
		CreatedBy string   `json:"created_by"`
	}{
		ClientID:  clientID,
		AccountID: accountID.String(),
		Scopes:    scopes,
		Audiences: audiences,
		CreatedBy: createdBy.String(),
	})
}

func NewServicePrincipalRevoked(now time.Time, rowID, accountID id.UUID, clientID string, revokedBy id.UUID) (Envelope, error) {
	return newSubjectEvent(now, EventServicePrincipalRevoked, rowID.String(), struct {
		ClientID  string `json:"client_id"`
		AccountID string `json:"account_id"`
		RevokedBy string `json:"revoked_by"`
	}{
		ClientID:  clientID,
		AccountID: accountID.String(),
		RevokedBy: revokedBy.String(),
	})
}

func NewServicePrincipalRotated(now time.Time, rowID, accountID id.UUID, clientID string, rotatedBy id.UUID) (Envelope, error) {
	return newSubjectEvent(now, EventServicePrincipalRotated, rowID.String(), struct {
		ClientID  string `json:"client_id"`
		AccountID string `json:"account_id"`
		RotatedBy string `json:"rotated_by"`
	}{
		ClientID:  clientID,
		AccountID: accountID.String(),
		RotatedBy: rotatedBy.String(),
	})
}

// NewServicePrincipalTokenMinted is the audit record for a machine grant.
//
// Its subject is the principal's own row id — the actor that may be revoked —
// and the payload carries the account, the exact scope and audience granted,
// and the reason and trace_id the caller supplied. No credential or digest is
// here: an event reaches every subscriber, and a bearer value does not belong
// in a log.
func NewServicePrincipalTokenMinted(
	now time.Time, rowID, accountID id.UUID, clientID, scope, audience, reason, traceID string,
) (Envelope, error) {
	return newSubjectEvent(now, EventServicePrincipalTokenMinted, rowID.String(), struct {
		ClientID  string `json:"client_id"`
		AccountID string `json:"account_id"`
		ActorID   string `json:"actor_id"`
		Scope     string `json:"scope"`
		Audience  string `json:"audience"`
		Reason    string `json:"reason,omitempty"`
		TraceID   string `json:"trace_id,omitempty"`
	}{
		ClientID:  clientID,
		AccountID: accountID.String(),
		ActorID:   rowID.String(),
		Scope:     scope,
		Audience:  audience,
		Reason:    reason,
		TraceID:   traceID,
	})
}
