package oidc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

// Storage is this service's op.Storage.
//
// It is built once and shared. Every field is immutable after construction and
// none of them is per-request state, so there is nothing to synchronize.
type Storage struct {
	store     *Store
	profiles  ProfileReader
	githubIDs GitHubIDReader
	key       *SigningKey
	clk       clock.Clock
	read      db.QuerierSource
	loginBase string
	// events is the audit appender for machine grants. It is nil only for a
	// caller that cannot write to the outbox (a claim-only test), and that
	// caller cannot mint a diagnostics token in production.
	events EventAppender
}

// GitHubIDReader answers "which GitHub account has this user linked", for the
// `github_id` claim.
//
// An interface for the reason ProfileReader is one: this adapter's job is to
// answer the library's questions, and how a linked account is stored is the
// `oauth` package's business. It also keeps the claim testable without a
// database tier — the alternative is a test that only runs against Postgres,
// which is the same reason every other seam in this package is an interface.
//
// The interface is structurally identical to `oauth.GitHubIDReader`, so
// `*oauth.Store` satisfies it with no adapter and no wrapper. That is checked
// rather than assumed: see the compile-time assertion below.
type GitHubIDReader interface {
	GitHubIDForUser(ctx context.Context, q db.Querier, userID id.UUID) (string, error)
}

// One sentinel for "this user has not linked GitHub", owned by `oauth` because
// `oauth` owns the table and `oidc` does not depend on it — the arrow points this
// way, so an alias and not a second `errors.New`. Two names for one condition is
// how the token endpoint's omission branch and the store's lookup drift apart,
// and the failure mode is nasty: the branch stops matching, "this user never
// linked GitHub" surfaces as a 500 from the token endpoint, and MD19's publisher
// gets an error instead of the "no publisher record" refusal it is owed.
var ErrNoGitHubAccount = oauth.ErrNoGitHubAccount

var (
	_ op.Storage                        = (*Storage)(nil)
	_ op.ClientCredentialsStorage       = (*Storage)(nil)
	_ op.CanGetPrivateClaimsFromRequest = (*Storage)(nil)
	_ GitHubIDReader                    = (*oauth.Store)(nil)
	_ op.AuthRequest                    = (*AuthRequest)(nil)
	_ op.CanSetUserinfoFromRequest      = (*Storage)(nil)
)

// NewStorage wires the adapter.
//
// githubIDs is the `github_id` claim's reader and may be nil ONLY by a caller
// that asks for no `publish` scope, in which case a request carrying one gets the
// same omission a user with no linked account gets. It is a parameter rather than
// a package-level global for the reason `profiles` is: a test drives it with a
// fake, and a global would make two tests in one package share a claim set.
func NewStorage(store *Store, profiles ProfileReader, githubIDs GitHubIDReader, key *SigningKey, clk clock.Clock, read db.QuerierSource, loginBase string) *Storage {
	return NewStorageWithEvents(store, profiles, githubIDs, key, clk, read, loginBase, nil)
}

// NewStorageWithEvents is the production constructor: the outbox appender is
// what makes a machine mint auditable. It is a separate constructor so a caller
// with no database (the claim and discovery tests) can keep using NewStorage
// without a fake appender.
func NewStorageWithEvents(store *Store, profiles ProfileReader, githubIDs GitHubIDReader, key *SigningKey, clk clock.Clock, read db.QuerierSource, loginBase string, events EventAppender) *Storage {
	return &Storage{store: store, profiles: profiles, githubIDs: githubIDs, key: key, clk: clk, read: read, loginBase: loginBase, events: events}
}

// GetClientByClientID returns a registration, or an error the library turns into
// a 400 on the authorization endpoint.
//
// A revoked client is ErrRevoked rather than ErrNotFound, and the difference
// does not reach a caller: the library renders both as the same invalid_request
// with the same description. It is kept apart internally so the log says which
// happened, because "a revoked client is still being called" is an incident and
// "a client id does not exist" is a typo.
func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	client, err := s.store.ClientByClientID(ctx, s.read.Queryer(), clientID)
	if err != nil {
		return nil, err
	}
	return s.protocolClient(client)
}

// AuthorizeClientIDSecret checks a token request's credential.
//
// Two refusals and one answer, all constant in what they disclose. The digest
// comparison is an indexed SQL equality, the same construction
// internal/sessions uses, and the reason is written there: the presented value
// is 32 random bytes with no structure to time an attack against, and the lookup
// is an ordinary indexed read either way.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	client, err := s.store.ClientByClientID(ctx, s.read.Queryer(), clientID)
	if err != nil {
		return ErrInvalidSecret
	}
	if !client.IsActive() {
		return ErrRevoked
	}
	// A public client cannot authenticate with a secret it never had. Without
	// this refusal a caller could present a basic-auth header for a public
	// client and have the library treat it as a confidential one.
	if client.IsPublic() || client.SecretDigest != SecretDigest(clientSecret) {
		return ErrInvalidSecret
	}
	return nil
}

type protocolClient struct {
	client    Client
	loginBase string
}

func (s *Storage) protocolClient(c Client) (op.Client, error) {
	if !c.IsActive() {
		return nil, ErrRevoked
	}
	return protocolClient{client: c, loginBase: s.loginBase}, nil
}

func (c protocolClient) GetID() string { return c.client.ClientID }

// RedirectURIs is the allow-list, and this service implements NO glob interface.
//
// op.HasRedirectGlobs is the library's escape hatch for pattern matching, and
// not implementing it is the decision: checkURIAgainstRedirects asks
// slices.Contains first and only then consults the optional interface, so a
// client that does not implement it can be matched by nothing but equality.
// That is what makes `https://app.example.com.evil.com/cb` a refusal against a
// registered `https://app.example.com/cb`.
func (c protocolClient) RedirectURIs() []string { return c.client.RedirectURIs }

func (c protocolClient) PostLogoutRedirectURIs() []string { return nil }

// ApplicationType is web for a confidential client and native for a public
// one. The library uses it to permit loopback http redirect URIs for native
// applications, which is the case a locally developed browser or desktop
// product needs; non-loopback http is still refused at registration time.
func (c protocolClient) ApplicationType() op.ApplicationType {
	if c.client.IsPublic() {
		return op.ApplicationTypeNative
	}
	return op.ApplicationTypeWeb
}

// AuthMethod is HTTP Basic for a confidential client and none for a public
// one. The library checks the registration's method before it asks for a
// secret, and requires a code challenge when it is none — the protocol
// decision stays in the library rather than being restated in a handler.
func (c protocolClient) AuthMethod() oidc.AuthMethod {
	if c.client.IsPublic() {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic
}

// ResponseTypes is code only. No implicit flow: an implicit token arrives in a
// URL fragment, which is a worse place for a credential than a POST body, and
// the brief's flow is code + PKCE.
func (c protocolClient) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

// GrantTypes comes from the registration, so a client that registered
// authorization_code and nothing else is refused anything else at the token
// endpoint.
func (c protocolClient) GrantTypes() []oidc.GrantType {
	out := make([]oidc.GrantType, 0, len(c.client.GrantTypes))
	for _, g := range c.client.GrantTypes {
		out = append(out, oidc.GrantType(g))
	}
	return out
}

// LoginURL is where the browser goes to authenticate.
//
// This is the one place the protocol hands control to something that is not the
// protocol, and it is this service's OWN endpoint — the same sessions, the same
// cookie, the same password check as POST /v1/session. A separate sign-in for
// OIDC would be a second credential store, which is the thing a security boundary
// is not allowed to have.
//
// IT IS NOT THE LOGIN UI, and it is not compiled in, and that is the decision
// loginui.go exists to state. The library calls this the moment a flow needs a
// person, and the answer is always an address on this origin; whether a page
// renders here is not this method's business and is not anybody's, because this
// service renders no HTML. Provider.LoginRedirect is the second hop.
func (c protocolClient) LoginURL(requestID string) string {
	return c.loginBase + "/" + requestID
}

// AccessTokenType is JWT, so the access token is signed with the published key
// and verifiable by gateway without a round trip to this service.
func (c protocolClient) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }

// IDTokenLifetime is core's access-token cap, applied to the id_token as well. An
// id_token is a credential, and a product holding one for a week is holding a
// week-old assertion about who somebody is.
func (c protocolClient) IDTokenLifetime() time.Duration { return IDTokenTTL }

// DevMode is false. DevMode relaxes the library's redirect-URI rules — plain
// http, native loopback — and those are already handled by refusing non-loopback
// http at REGISTRATION time. Two places to relax a rule is one too many.
func (c protocolClient) DevMode() bool { return false }

// RestrictAdditionalIdTokenScopes and RestrictAdditionalAccessTokenScopes pass
// through. A client may only be granted scopes it registered for, and that is
// enforced in validateScopes below rather than here: this hook is a narrowing
// filter and implementing it as one would be a second answer to the same
// question.
func (c protocolClient) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c protocolClient) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}

// IsScopeAllowed is the client's own scope list, which is what lets a custom
// scope — `accounts` — survive the library's ValidateAuthReqScopes, which drops
// anything it does not recognize.
func (c protocolClient) IsScopeAllowed(scope string) bool { return c.client.AllowsScope(scope) }

// IDTokenUserinfoClaimsAssertion is true, so the id_token carries the email and
// the name as well as the sub.
//
// A product that has to make a second round trip to userinfo to learn a user's
// email is a product with a second failure mode on its sign-in path, and the
// claims are already in the rows this service just read. It also means the
// `email` scope has to be granted for them to appear — a client that did not ask
// for email gets a token with no email in it.
func (c protocolClient) IDTokenUserinfoClaimsAssertion() bool { return true }

// ClockSkew is zero. The provider and the verifier are the same deployment's
// concern, and a skew that hides a clock disagreement is a skew that hides it
// until the token is out of tolerance in the other direction.
func (c protocolClient) ClockSkew() time.Duration { return 0 }

// ---------------------------------------------------------------------------
// the signing key
// ---------------------------------------------------------------------------

func (s *Storage) SigningKey(context.Context) (op.SigningKey, error) {
	if s.key == nil {
		return nil, ErrNoSigningKey
	}
	return s.key, nil
}

// SignatureAlgorithms is RS256 and nothing else. gateway pins RS256 before it
// fetches anything, and a discovery document advertising a second algorithm is a
// document promising a key this service does not publish.
func (s *Storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet is the published set: the one public key.
func (s *Storage) KeySet(context.Context) ([]op.Key, error) {
	if s.key == nil {
		return nil, ErrNoSigningKey
	}
	return []op.Key{PublicKeyOf(s.key)}, nil
}

// CreateAuthRequest records a validated request.
//
// prompt=none is refused here rather than answered: with no interaction there is
// no way for the user to log in, so the honest answer is login_required, and
// answering it from the storage layer means every route into the flow gets it.
func (s *Storage) CreateAuthRequest(ctx context.Context, authReq *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	if slices.Contains(authReq.Prompt, oidc.PromptNone) {
		return nil, oidc.ErrLoginRequired()
	}

	client, err := s.store.ClientByClientID(ctx, s.read.Queryer(), authReq.ClientID)
	if err != nil {
		return nil, err
	}

	// The resource audience is resolved here, from the registration, and
	// written on the request. A change to the registration after this point
	// cannot re-aim a code already in a browser's hands.
	now := s.clk.Now()
	request, err := s.store.CreateAuthRequest(ctx, s.read.Queryer(), NewAuthRequest{
		ClientRowID:         client.ID,
		Audience:            client.Audience,
		AccountID:           AuthorizationAccountID(ctx),
		RedirectURI:         authReq.RedirectURI,
		State:               authReq.State,
		Nonce:               authReq.Nonce,
		ResponseType:        string(authReq.ResponseType),
		ResponseMode:        string(authReq.ResponseMode),
		Scopes:              authReq.Scopes,
		CodeChallenge:       authReq.CodeChallenge,
		CodeChallengeMethod: string(authReq.CodeChallengeMethod),
		LoginHint:           authReq.LoginHint,
		CreatedAt:           now,
		ExpiresAt:           now.Add(AuthRequestTTL),
	})
	if err != nil {
		return nil, err
	}
	return &request, nil
}

func (s *Storage) AuthRequestByID(ctx context.Context, requestID string) (op.AuthRequest, error) {
	rowID, err := id.Parse(requestID)
	if err != nil {
		return nil, fmt.Errorf("%w: not an id this service issued", ErrAuthRequestNotFound)
	}
	request, err := s.store.AuthRequestByID(ctx, s.read.Queryer(), rowID, s.clk.Now())
	if err != nil {
		return nil, err
	}
	return &request, nil
}

// AuthRequestByCode redeems an authorization code.
//
// The single-use gate is inside the store's one conditional UPDATE, so this
// method is a thin wrapper — and the PKCE rule is enforced here, on the
// REQUEST rather than on the token request. A request that was stored without an
// S256 challenge cannot be redeemed even if something upstream let it through:
// the authorize handler refuses one, the table's CHECK refuses one, and this
// refuses one. Three gates for one rule is one more than a careful reader needs,
// and the cost of the extra is a line.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	request, err := s.store.ConsumeAuthCode(ctx, s.read.Queryer(), SecretDigest(code), s.clk.Now())
	if err != nil {
		return nil, err
	}
	if err := requireS256(request.CodeChallengeMethod); err != nil {
		return nil, err
	}
	if request.AccountID != nil && request.Subject != nil {
		if err := s.requireMembership(ctx, *request.Subject, request.AccountID); err != nil {
			return nil, err
		}
	}
	return &request, nil
}

func requireS256(method string) error {
	if method != string(oidc.CodeChallengeMethodS256) {
		return fmt.Errorf("%w: this provider requires PKCE with S256, the request carried %q", ErrNoAuthCode, method)
	}
	return nil
}

// SaveAuthCode stores the digest of a freshly minted code.
func (s *Storage) SaveAuthCode(ctx context.Context, requestID, code string) error {
	rowID, err := id.Parse(requestID)
	if err != nil {
		return ErrNoAuthCode
	}
	return s.store.SaveAuthCode(ctx, s.read.Queryer(), rowID, SecretDigest(code), s.clk.Now().Add(AuthorizationCodeTTL))
}

// DeleteAuthRequest tidies up after a token response. Idempotent; see the store.
func (s *Storage) DeleteAuthRequest(ctx context.Context, requestID string) error {
	rowID, err := id.Parse(requestID)
	if err != nil {
		return nil
	}
	return s.store.DeleteAuthRequest(ctx, s.read.Queryer(), rowID)
}

// The op.AuthRequest implementation, on the domain type. Read one section at a
// time: what the request SAYS, and what it produced.

func (r *AuthRequest) GetID() string { return r.ID.String() }

// GetACR is empty. This provider does not assert an authentication context class
// and a token that carried one would be a claim about a mechanism identity does
// not have yet.
func (r *AuthRequest) GetACR() string { return "" }

// GetAMR is `pwd` once a user has authenticated, and nothing before. A token
// that claimed a method nobody used is a token a relying party might make a
// decision on.
func (r *AuthRequest) GetAMR() []string {
	if r.AuthTime == nil {
		return nil
	}
	return []string{"pwd"}
}

// GetAudience is the resource the client registered, or the client itself
// when it registered no resource. The library uses this one answer for both
// tokens: the access token's aud is exactly this slice, and the id_token's
// generator appends client_id and sets azp, so an OIDC id_token still carries
// the client alongside the resource.
func (r *AuthRequest) GetAudience() []string {
	if r.Audience != "" {
		return []string{r.Audience}
	}
	return []string{r.ClientID}
}

// RequestedAccountID is the tenant this authorization asked to act in.
func (r *AuthRequest) RequestedAccountID() *id.UUID { return r.AccountID }

func (r *AuthRequest) GetAuthTime() time.Time {
	if r.AuthTime == nil {
		return time.Time{}
	}
	return *r.AuthTime
}

func (r *AuthRequest) GetClientID() string { return r.ClientID }

func (r *AuthRequest) GetCodeChallenge() *oidc.CodeChallenge {
	return &oidc.CodeChallenge{
		Challenge: r.CodeChallenge,
		Method:    oidc.CodeChallengeMethod(r.CodeChallengeMethod),
	}
}

func (r *AuthRequest) GetNonce() string                   { return r.Nonce }
func (r *AuthRequest) GetRedirectURI() string             { return r.RedirectURI }
func (r *AuthRequest) GetResponseType() oidc.ResponseType { return oidc.ResponseType(r.ResponseType) }
func (r *AuthRequest) GetResponseMode() oidc.ResponseMode { return oidc.ResponseMode(r.ResponseMode) }
func (r *AuthRequest) GetScopes() []string                { return r.Scopes }
func (r *AuthRequest) GetState() string                   { return r.State }

// GetSubject is the authenticated user, or "" before anyone has logged in.
func (r *AuthRequest) GetSubject() string {
	if r.Subject == nil {
		return ""
	}
	return r.Subject.String()
}

// Done reads auth_time rather than subject, and the distinction is load-bearing.
// A request can know who is expected — that is what an `id_token_hint` carries,
// and the library hands its subject to CreateAuthRequest — without anyone having
// authenticated, and a Done() that read the subject would let such a request
// build a token response with no user having typed a password.
func (r *AuthRequest) Done() bool { return r.AuthTime != nil }

// CreateAccessToken records an access token and returns its id and expiry.
//
// The id becomes the token's `jti` and is the only handle userinfo has on it, so
// it is minted here, once, and written and signed from the same value.
func (s *Storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	// A machine token has no user row and no oidc_clients registration. The
	// library only needs a jti and an expiry to sign the JWT; it must not reach
	// subjectOf/clientRowFor, which would look the principal up in the wrong
	// tables. Revocation therefore means "no new tokens", not "sweep this row".
	if machine, ok := request.(servicePrincipalRequest); ok {
		ttl := machine.ttl
		if ttl <= 0 {
			ttl = AccessTokenTTL
		}
		now := s.clk.Now()
		if s.events != nil {
			event, err := outbox.NewServicePrincipalTokenMinted(
				now, machine.principal.ID, machine.principal.AccountID, machine.principal.ClientID,
				spaceDelimited(machine.scopes), machine.audience, machine.reason, machine.traceID,
			)
			if err != nil {
				return "", time.Time{}, fmt.Errorf("building the machine token audit event: %w", err)
			}
			if err := s.events.Append(ctx, s.read.Queryer(), event); err != nil {
				return "", time.Time{}, fmt.Errorf("auditing the machine token mint: %w", err)
			}
		}
		return id.MustNew().String(), now.Add(ttl), nil
	}
	subject, err := subjectOf(request)
	if err != nil {
		return "", time.Time{}, err
	}

	clientRow, err := s.clientRowFor(ctx, clientIDOf(request))
	if err != nil {
		return "", time.Time{}, err
	}

	now := s.clk.Now()
	expiresAt := now.Add(AccessTokenTTL)
	tokenID := id.MustNew()

	if err := s.store.CreateAccessToken(ctx, s.read.Queryer(), NewAccessToken{
		ID:          tokenID,
		ClientRowID: clientRow.ID,
		Subject:     subject,
		Scopes:      request.GetScopes(),
		IssuedAt:    now,
		ExpiresAt:   expiresAt,
	}); err != nil {
		return "", time.Time{}, err
	}
	return tokenID.String(), expiresAt, nil
}

// CreateAccessAndRefreshTokens mints the pair the refresh grant exists for.
//
// It runs for the two grants that need a refresh token — the authorization-code
// exchange when the request carried `offline_access` (see the library's
// needsRefreshToken), and every refresh itself — and the difference between the
// two is `request`: a RefreshTokenRequest is already a refreshRequest, and the
// row it carries is the one being rotated, which is what links the chain.
//
// THE SCOPES ARE THE TOKEN'S OWN, NOT THE REQUEST'S AMBITION. The library hands
// over either the original scopes or a narrowed subset that was already
// validated against them, so what is written is what this token may continue to
// hold. A refresh is not an upgrade: it cannot widen a grant, and it does not
// need to narrow one because the narrowing already happened.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, _ string) (string, string, time.Time, error) {
	subject, err := subjectOf(request)
	if err != nil {
		return "", "", time.Time{}, err
	}

	clientRow, err := s.clientRowFor(ctx, clientIDOf(request))
	if err != nil {
		return "", "", time.Time{}, err
	}

	now := s.clk.Now()
	accessExpiresAt := now.Add(AccessTokenTTL)
	tokenID := id.MustNew()

	if err := s.store.CreateAccessToken(ctx, s.read.Queryer(), NewAccessToken{
		ID:          tokenID,
		ClientRowID: clientRow.ID,
		Subject:     subject,
		Scopes:      request.GetScopes(),
		IssuedAt:    now,
		ExpiresAt:   accessExpiresAt,
	}); err != nil {
		return "", "", time.Time{}, err
	}

	value, digest, err := NewRefreshTokenValue()
	if err != nil {
		return "", "", time.Time{}, err
	}
	refreshID := id.MustNew()
	if err := s.store.CreateRefreshToken(ctx, s.read.Queryer(), NewRefreshToken{
		ID:          refreshID,
		ClientRowID: clientRow.ID,
		Subject:     subject,
		TokenDigest: digest,
		Scopes:      request.GetScopes(),
		AccountID:   requestedAccount(request),
		IssuedAt:    now,
		ExpiresAt:   now.Add(RefreshTokenTTL),
	}); err != nil {
		return "", "", time.Time{}, err
	}

	if spent, ok := request.(refreshRequest); ok {
		if err := s.store.ReplaceRefreshToken(ctx, s.read.Queryer(), spent.row.ID, refreshID); err != nil {
			return "", "", time.Time{}, err
		}
	}

	return tokenID.String(), value, accessExpiresAt, nil
}

type refreshRequest struct {
	row      RefreshToken
	clientID string
	// audience is resolved from the live registration when the refresh token
	// is claimed. The audience is a property of the registration; the account
	// is a property of the authorization and lives on row.
	audience string
}

func (r refreshRequest) GetAMR() []string {
	return []string{"pwd"}
}

func (r refreshRequest) GetAudience() []string {
	if r.audience != "" {
		return []string{r.audience}
	}
	return []string{r.clientID}
}

func (r refreshRequest) RequestedAccountID() *id.UUID { return r.row.AccountID }
func (r refreshRequest) GetAuthTime() time.Time {
	return r.row.IssuedAt
}
func (r refreshRequest) GetClientID() string { return r.clientID }
func (r refreshRequest) GetScopes() []string { return r.row.Scopes }
func (r refreshRequest) GetSubject() string  { return r.row.Subject.String() }

// SetCurrentScopes records the narrowing a caller asked for. The library calls
// it after validating the requested scopes are a subset of the original ones, so
// storing them is recording a check that already passed rather than making one.
func (r *refreshRequest) SetCurrentScopes(scopes []string) { r.row.Scopes = slices.Clone(scopes) }

// TokenRequestByRefreshToken claims a presented refresh token for one use.
//
// The claim is the store's single conditional UPDATE, so two concurrent
// presentations of the same value cannot both win, and a value that was already
// spent comes back as ErrRefreshTokenReused with its whole family revoked. The
// error reaches a client as RFC 6749's `invalid_grant`, which is the only thing
// it can honestly be: a refused refresh is a sign-in, and a sign-in is not an
// error a product reports to a user with any more detail than "again".
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, refreshToken string) (op.RefreshTokenRequest, error) {
	claimed, err := s.store.RotateRefreshToken(ctx, s.read.Queryer(), SecretDigest(refreshToken), s.clk.Now())
	if err != nil {
		return nil, err
	}

	client, err := s.store.ClientByRowID(ctx, s.read.Queryer(), claimed.ClientRowID)
	if err != nil {
		return nil, err
	}
	if !client.IsActive() {
		return nil, ErrRevoked
	}
	if err := s.requireMembership(ctx, claimed.Subject, claimed.AccountID); err != nil {
		return nil, err
	}

	audience := client.Audience
	if audience == "" {
		audience = client.ClientID
	}
	return &refreshRequest{row: claimed, clientID: client.ClientID, audience: audience}, nil
}

// GetRefreshTokenInfo answers the optional CanRefreshTokenInfo question, for a
// revocation endpoint this packet does not mount.
//
// It is implemented rather than left refusing because it is now a question this
// service can answer correctly, and a refusal that says "not a refresh token"
// about a token that is one would be a lie waiting for the day somebody mounts
// the endpoint — the same argument RevokeToken carries. It does NOT claim the
// token: this is a read, and claiming would turn an introspection into a
// rotation.
func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, token string) (string, string, error) {
	row, err := s.store.RefreshToken(ctx, s.read.Queryer(), SecretDigest(token))
	if err != nil {
		if errors.Is(err, ErrNoRefreshToken) {
			return "", "", op.ErrInvalidRefreshToken
		}
		return "", "", err
	}
	client, err := s.store.ClientByRowID(ctx, s.read.Queryer(), row.ClientRowID)
	if err != nil || client.ClientID != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return row.Subject.String(), row.ID.String(), nil
}

// TerminateSession is a no-op, and it is honest about why.
//
// There is no per-client session store: an OIDC token is a signed JWT with a row
// behind it, and "logging out of a product" in this service means the user
// revokes the session that minted the code, which is DELETE /v1/session and has
// nothing to do with a client id. Deleting rows here would be a plausible-looking
// implementation of a feature that does not exist.
func (s *Storage) TerminateSession(context.Context, string, string) error { return nil }

// RevokeAccessTokensForClient stops every token issued to a registration.
//
// It runs from RevokeClient, not from the revocation endpoint: a revoked
// registration whose access tokens keep working for up to fifteen more minutes
// is a revoked registration that is not revoked. It is a bulk UPDATE and it is
// idempotent.
func (s *Storage) RevokeAccessTokensForClient(ctx context.Context, q db.Querier, clientRowID id.UUID, at time.Time) error {
	const query = `UPDATE oidc_access_tokens SET revoked_at = $2 WHERE client_row_id = $1 AND revoked_at IS NULL`
	if _, err := q.Exec(ctx, query, clientRowID, at); err != nil {
		return fmt.Errorf("oidc: revoking a client's access tokens: %w", err)
	}
	return nil
}

// RevokeRefreshTokensForClient stops every refresh token issued to a
// registration.
//
// It runs in the SAME transaction as RevokeClient, which is the only reason it
// works: a sweep in a second transaction would leave a window in which the
// registration is revoked and its thirty-day credentials are not, and a client
// refreshing inside that window gets a new access token minted by a revocation
// that has already happened. Storage's method rather than the Store's for the
// reason RevokeAccessTokensForClient's is — it is a property of the flow.
func (s *Storage) RevokeRefreshTokensForClient(ctx context.Context, q db.Querier, clientRowID id.UUID, at time.Time) error {
	return s.store.RevokeRefreshTokensForClient(ctx, q, clientRowID, at)
}

// RevokeToken implements RFC 7009 for one token.
//
// The endpoint is NOT mounted in this packet, so this method is unreachable
// today. It is implemented rather than stubbed because the interface requires it
// and a method that returned a fake success would be a lie waiting for the day
// somebody mounts the endpoint. Revoking an unknown token returns nil, which is
// what RFC 7009 §2.2 requires: "the authorization server responds with HTTP
// status code 200" whether or not the token existed.
//
// A refresh token is now a second thing a caller can present, and the answer for
// it is the family rather than the row: revoking one link of a chain and leaving
// its successor live is a revocation that does nothing, which is why the two
// paths are told apart by the digest lookup rather than by a "does it look like
// an id" decision on the presented string.
func (s *Storage) RevokeToken(ctx context.Context, tokenOrTokenID, _, _ string) *oidc.Error {
	now := s.clk.Now()

	refresh, err := s.store.RefreshToken(ctx, s.read.Queryer(), SecretDigest(tokenOrTokenID))
	if err != nil {
		if !errors.Is(err, ErrNoRefreshToken) {
			return oidc.ErrServerError().WithParent(err)
		}
	} else {
		if _, err := s.store.RevokeRefreshTokenFamily(ctx, s.read.Queryer(), refresh.ID, now); err != nil {
			return oidc.ErrServerError().WithParent(err)
		}
		return nil
	}

	parsed, err := id.Parse(tokenOrTokenID)
	if err != nil {
		return nil
	}
	if err := s.store.RevokeAccessToken(ctx, s.read.Queryer(), parsed, now); err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	return nil
}

// SetUserinfoFromScopes is empty on purpose.
//
// The library marks it deprecated and calls SetUserinfoFromRequest instead. An
// implementation here would be a second answer to the same question, and the
// second one is the one a later reader would trust.
func (s *Storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}

// SetUserinfoFromRequest fills an id_token's claims.
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, request op.IDTokenRequest, scopes []string) error {
	return s.setUserinfo(ctx, userinfo, request.GetSubject(), request.GetClientID(), scopes)
}

// SetUserinfoFromToken fills a userinfo response.
//
// The scopes come from the TOKEN, not from the request and not from the client:
// a token granted `openid email` must not be able to ask userinfo for `accounts`,
// because userinfo is called with whatever token a caller has and the caller's
// holding it proves nothing about what it was granted.
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, _, _ string) error {
	parsed, err := id.Parse(tokenID)
	if err != nil {
		return ErrNoAccessToken
	}
	token, err := s.store.AccessToken(ctx, s.read.Queryer(), parsed)
	if err != nil {
		// A service token has no row, so its jti lands here. Refuse it as a
		// token that identifies nobody rather than turning userinfo into a 500.
		if errors.Is(err, ErrNoAccessToken) {
			return ErrNoAccessToken
		}
		return err
	}
	client, err := s.store.ClientByRowID(ctx, s.read.Queryer(), token.ClientRowID)
	if err != nil {
		return err
	}
	return s.setUserinfo(ctx, userinfo, token.Subject.String(), client.ClientID, token.Scopes)
}

func (s *Storage) setUserinfo(ctx context.Context, userinfo *oidc.UserInfo, subject, clientID string, scopes []string) error {
	client, err := s.store.ClientByClientID(ctx, s.read.Queryer(), clientID)
	if err != nil {
		return err
	}

	granted := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if client.AllowsScope(scope) {
			granted = append(granted, scope)
		}
	}
	if !slices.Contains(granted, ScopeOpenID) {
		return fmt.Errorf("%w: this token was granted no openid scope, so it identifies nobody", ErrNoProfile)
	}

	parsed, err := id.Parse(subject)
	if err != nil {
		return fmt.Errorf("%w: the subject on this token is not an id", ErrNoProfile)
	}
	profile, err := s.profiles.Profile(ctx, s.read.Queryer(), parsed)
	if err != nil {
		return err
	}

	userinfo.Subject = profile.UserID.String()

	if slices.Contains(granted, ScopeEmail) {
		userinfo.Email = profile.Email
		userinfo.AppendClaims(ClaimEmailVerified, profile.EmailVerified)
	}
	if slices.Contains(granted, ScopeProfile) {
		userinfo.Name = profile.Name
	}
	if slices.Contains(granted, ScopeAccounts) {
		userinfo.AppendClaims(ClaimAccounts, accountsClaim(profile.Accounts))
	}
	return nil
}

const (
	ClaimEmailVerified = "email_verified"
	ClaimAccounts      = "accounts"
	ClaimGitHubID      = "github_id"
)

// GetPrivateClaimsFromScopes fills the access token's custom claims.
//
// Two claims, both of which core's conventions ask for by a name that does not
// fit what this service knows:
//
//   - `scope`, a space-delimited string. RFC 9068 registers that name, gateway's
//     verifier reads exactly that, and it is the one a scope gate in any
//     language will look for. core's prose says `scopes`; the disagreement is
//     recorded in README.md and is a one-line change if the manager rules the
//     other way.
//   - `accounts`, the array. core's prose asks for `account_id`, singular, and
//     this service has no single one: a user of a anywaye product is a member of a
//     personal account and usually of several team accounts, and a token
//     carrying one of them would be wrong for all the others.
//   - `github_id`, a string. On the `publish` scope, for MD21's publisher path.
//
// THE TWO SCOPED CLAIMS ARE INDEPENDENT, and the shape below is what makes that
// true rather than accidental: each is behind its own `if`, and the early return
// that used to guard the `accounts` one is gone. Written as one guarded block the
// second claim would have been unreachable for every client that asked for
// `publish` alone, which is the only client that wants it.
func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	claims := map[string]any{"scope": spaceDelimited(scopes)}

	wantsAccounts := slices.Contains(scopes, ScopeAccounts)
	wantsPublish := slices.Contains(scopes, ScopePublish)
	if !wantsAccounts && !wantsPublish {
		return claims, nil
	}

	parsed, err := id.Parse(userID)
	if err != nil {
		return nil, fmt.Errorf("%w: the subject on this token is not an id", ErrNoProfile)
	}

	if wantsAccounts {
		profile, err := s.profiles.Profile(ctx, s.read.Queryer(), parsed)
		if err != nil {
			return nil, err
		}
		claims[ClaimAccounts] = accountsClaim(profile.Accounts)
	}

	if wantsPublish && s.githubIDs != nil {
		githubID, err := s.githubIDs.GitHubIDForUser(ctx, s.read.Queryer(), parsed)
		switch {
		case err == nil:
			claims[ClaimGitHubID] = githubID
		case errors.Is(err, ErrNoGitHubAccount):
		default:
			return nil, err
		}
	}

	return claims, nil
}

// SetIntrospectionFromToken refuses, because the endpoint is not mounted.
//
// Introspection is how a resource server asks "is this token still good", and
// this service answers that question locally: gateway verifies the signature
// against the published JWKS and the row behind the `jti` is what stops a revoked
// token. A second mechanism would be a second answer.
func (s *Storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return errors.New("oidc: token introspection is not implemented; verify against the published JWKS")
}

// GetKeyByIDAndClientID refuses: no client in this service authenticates with a
// private key JWT, so there is no key to find.
func (s *Storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("oidc: private_key_jwt client authentication is not implemented")
}

// ValidateJWTProfileScopes refuses, for the same reason. The library's
// GrantTypes() advertises the JWT profile grant unconditionally and this method is
// the only place a service can say no to it at the token endpoint.
func (s *Storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errors.New("oidc: the JWT profile authorization grant is not implemented")
}

// Health is nil. The provider's own /ready endpoint is not mounted — this
// service's /readyz is the one that probes Postgres — and this method exists only
// because op.Storage declares it.
func (s *Storage) Health(context.Context) error { return nil }

func subjectOf(request op.TokenRequest) (id.UUID, error) {
	parsed, err := id.Parse(request.GetSubject())
	if err != nil {
		return id.UUID{}, fmt.Errorf("%w: the request's subject is not an id this service issued", ErrNoProfile)
	}
	return parsed, nil
}

// clientIDOf reads the client handle off a human token request. The audience
// is NOT that handle when a client registered a resource audience.
func clientIDOf(request op.TokenRequest) string {
	if withID, ok := request.(interface{ GetClientID() string }); ok {
		return withID.GetClientID()
	}
	return ""
}

// clientRowFor looks the registration up by CLIENT ID, never by the token's
// audience: with a resource audience configured, the two are deliberately
// different strings and an audience-keyed lookup would find no client at all.
func (s *Storage) clientRowFor(ctx context.Context, clientID string) (Client, error) {
	if clientID == "" {
		return Client{}, fmt.Errorf("%w: this token would have no client", ErrNoProfile)
	}
	client, err := s.store.ClientByClientID(ctx, s.read.Queryer(), clientID)
	if err != nil {
		return Client{}, err
	}
	if !client.IsActive() {
		return Client{}, ErrRevoked
	}
	return client, nil
}

func spaceDelimited(scopes []string) string {
	sorted := slices.Clone(scopes)
	slices.Sort(sorted)
	out := ""
	for i, scope := range sorted {
		if i > 0 {
			out += " "
		}
		out += scope
	}
	return out
}
