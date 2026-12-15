package oidc

import (
	"context"
	"errors"
	"fmt"

	"github.com/anywaye/identity/internal/platform/id"
)

// ErrAccountNotMember is the refusal at both token-issuing gates. The
// library turns it into RFC 6749's invalid_grant, which is the only thing a
// client should learn: a refused account-scoped token is a sign-in that did
// not succeed, not a directory of which tenants the user belongs to.
var ErrAccountNotMember = errors.New("the authenticated subject is not a member of the requested account")

// authorizationAccountKey carries the optional `account_id` form/query
// parameter from /oidc/authorize into Storage.CreateAuthRequest. zitadel's
// oidc.AuthRequest has no field for it, and adding a field to a struct the
// library decodes would be a second source of truth for the same parameter.
//
// The value is a REQUEST, not a grant: nothing here chooses among the
// subject's memberships. A token is issued for this account only if the
// subject is a member of it, checked again at code redemption and again on
// every refresh.
type authorizationAccountKey struct{}

// WithAuthorizationAccountID binds an authorization request to one account.
func WithAuthorizationAccountID(ctx context.Context, accountID id.UUID) context.Context {
	return context.WithValue(ctx, authorizationAccountKey{}, accountID)
}

// AuthorizationAccountID returns the requested account, or nil when the
// caller did not ask for one. The returned pointer is to a copy: a caller
// cannot reach back into the context and change what was stored.
func AuthorizationAccountID(ctx context.Context) *id.UUID {
	accountID, ok := ctx.Value(authorizationAccountKey{}).(id.UUID)
	if !ok || accountID.IsZero() {
		return nil
	}
	return &accountID
}

// requireMembership re-answers the authorization question at the moment a
// credential is issued. A membership the user had at authorize time may have
// been revoked by the time a code is redeemed or a refresh is rotated, and a
// token minted from the old fact would outlive the revocation for its whole
// lifetime. The profile reader is the same one userinfo uses, so "member of
// account X" has one definition in this service.
func (s *Storage) requireMembership(ctx context.Context, subject id.UUID, accountID *id.UUID) error {
	if accountID == nil || accountID.IsZero() {
		return nil
	}
	profile, err := s.profiles.Profile(ctx, s.read.Queryer(), subject)
	if err != nil {
		return err
	}
	for _, membership := range profile.Accounts {
		if membership.AccountID == *accountID {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrAccountNotMember, accountID)
}

// requestedAccount reads the binding off either kind of human token request.
// A machine request has no binding and does not implement the interface.
type accountBindingRequest interface {
	RequestedAccountID() *id.UUID
}

func requestedAccount(request interface{ GetSubject() string }) *id.UUID {
	binding, ok := request.(accountBindingRequest)
	if !ok {
		return nil
	}
	return binding.RequestedAccountID()
}
