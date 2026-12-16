package oidc

import (
	"context"
	"errors"
	"fmt"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenancy"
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
//
// The read runs inside a transaction that calls tenancy.BeginUser first, for
// the same reason ClientCredentials resolves a presented digest in a credential
// transaction: account_users is FORCE-RLS'd on the members policy
// `user_id = anywaye.current_user_id()`, and begin_user is transaction-local.
// A bare pool has already forgotten the identity by the next statement, so a
// read on s.read would see zero memberships — including the subject's own — and
// turn the owner of the requested account into a non-member. Both token-issuing
// gates, AuthRequestByCode and TokenRequestByRefreshToken, go through here, so
// one transaction boundary fixes both.
func (s *Storage) requireMembership(ctx context.Context, subject id.UUID, accountID *id.UUID) error {
	if accountID == nil || accountID.IsZero() {
		return nil
	}
	var profile Profile
	err := s.store.TxRunner().Do(ctx, func(ctx context.Context, q db.Querier) error {
		if err := tenancy.BeginUser(ctx, q, subject); err != nil {
			return err
		}
		found, err := s.profiles.Profile(ctx, q, subject)
		if err != nil {
			return err
		}
		profile = found
		return nil
	})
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
