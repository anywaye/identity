package oidc

import (
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/anywaye/identity/internal/platform/id"
)

// ErrNoAccountID, ErrRunIDRequired and ErrCapabilityRequired are the three
// pieces a harness run token cannot be signed without.
//
// A run token without an account is a cross-tenant credential; one without a
// run id is not tied to the session it was minted for; one without an explicit
// capability is a fresh bearer credential with an implicit authority. Each is
// refused here rather than defaulted at the signer, because a signer that
// invented any of the three would make the handler's checks optional.
var (
	ErrNoAccountID        = errors.New("an account-scoped token requires an account_id")
	ErrRunIDRequired      = errors.New("a harness run token requires a run_id")
	ErrCapabilityRequired = errors.New("a harness run token requires an explicit scope")
)

// harnessRunAudience is the one audience whose token carries the run claims.
// The rest of the fleet's audiences keep the original, minimal claim set.
const harnessRunAudience = "harness"

// AccountTokenTTL is how long an exchanged access token lives.
//
// Fifteen minutes, and the number is a decision about what the token is FOR
// rather than a security dial. It is minted from a live session by a server-side
// caller (an app's own backend, holding the user's session credential) and handed
// to exactly one service for the length of one request-bearing burst; it is
// re-mintable for as long as the session is valid, so a short life costs a caller
// nothing and bounds the window in which a leaked token outlives the session that
// produced it. It is deliberately NOT the session's lifetime: a token that lives
// as long as the session is a second session, with none of the revocation.
const AccountTokenTTL = 15 * time.Minute

// MintedToken is one access token, ready to hand to the service that asked for it.
type MintedToken struct {
	Token     string
	ExpiresAt time.Time
}

type accountTokenClaims struct {
	Issuer    string `json:"iss"`
	Audience  string `json:"aud"`
	Subject   string `json:"sub"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	JWTID     string `json:"jti"`
	AccountID string `json:"account_id"`
	TenantID  string `json:"tenant_id,omitempty"`
	RunID     string `json:"run_id,omitempty"`
	Scopes    string `json:"scopes,omitempty"`
	Scope     string `json:"scope,omitempty"`
}

// MintAccountToken signs a short-lived access token for one account.
//
// ## What it is, and what the membership check is not
//
// This is the session-to-token exchange: the caller has already proved, with a
// session credential, that it is the subject; it names the one account it wants
// to act in, and what happens HERE is the check that the subject is a member of
// that account. The check lives at mint time on purpose. The alternative — a
// token carrying every membership and each receiving service choosing one per
// request — is the option `internal/oidc/profiles.go` records the objection to:
// "whichever entry the client meant" is a tenancy key nobody chose, and the first
// service that guessed produces a cross-tenant read that looks like it works.
// Binding the account into the signature makes the choice explicit, made once, by
// the party that is allowed to make it.
//
// The check itself is NOT here: this method signs what it is told, and the HTTP
// layer resolves the membership through the tenancy use cases before calling it.
// A signer that re-derived authorization would be a second policy engine beside
// the one that owns membership.
//
// `now` is passed rather than read so the `iat` and `exp` of a token are the
// instant the caller already established — the same rule every store in this
// service follows (see httpapi's `clk`), and the reason a test can mint a token
// whose whole life is in a frozen second.
func (p *Provider) MintAccountToken(subject, accountID, tenantID id.UUID, audience string, now time.Time) (MintedToken, error) {
	return p.mintAccountToken(subject, accountID, tenantID, audience, "", "", now)
}

// MintHarnessRunToken signs a short-lived access token for one harness run.
//
// It is the same exchange as MintAccountToken, with three extra facts signed
// in: the account, the run the website started, and the capability set that
// run may use. It shares the 15-minute TTL and the published signing key, so a
// run credential is a bounded session-derived token and never a stored agent
// credential — there is no row to outlive the run and no refresh path.
//
// The capability comes in as a sorted, space-separated string, the same wire
// shape the scoped-API-token claim document uses, and is emitted under both
// claim names the fleet reads. This method does not validate it: the HTTP
// layer resolves the scope vocabulary before asking for a signature, just as
// it resolves membership before asking for an account.
func (p *Provider) MintHarnessRunToken(subject, accountID, tenantID id.UUID, runID, scope string, now time.Time) (MintedToken, error) {
	switch {
	case accountID.IsZero():
		return MintedToken{}, ErrNoAccountID
	case runID == "":
		return MintedToken{}, ErrRunIDRequired
	case scope == "":
		return MintedToken{}, ErrCapabilityRequired
	}
	return p.mintAccountToken(subject, accountID, tenantID, harnessRunAudience, runID, scope, now)
}

func (p *Provider) mintAccountToken(subject, accountID, tenantID id.UUID, audience, runID, scope string, now time.Time) (MintedToken, error) {
	key := p.storage.key
	if key == nil {
		return MintedToken{}, ErrNoSigningKey
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: key.SignatureAlgorithm(), Key: key.Key()},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), key.ID()),
	)
	if err != nil {
		return MintedToken{}, fmt.Errorf("building the token signer: %w", err)
	}

	jwtID, err := id.New()
	if err != nil {
		return MintedToken{}, fmt.Errorf("minting a token id: %w", err)
	}

	expiresAt := now.Add(AccountTokenTTL)
	token, err := jwt.Signed(signer).Claims(accountTokenClaims{
		Issuer:    p.issuer,
		Audience:  audience,
		Subject:   subject.String(),
		IssuedAt:  now.Unix(),
		ExpiresAt: expiresAt.Unix(),
		JWTID:     jwtID.String(),
		AccountID: accountID.String(),
		TenantID:  tenantID.String(),
		RunID:     runID,
		Scopes:    scope,
		Scope:     scope,
	}).Serialize()
	if err != nil {
		return MintedToken{}, fmt.Errorf("signing the access token: %w", err)
	}

	return MintedToken{Token: token, ExpiresAt: expiresAt}, nil
}
