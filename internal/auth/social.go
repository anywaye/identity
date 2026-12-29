package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/recovery"
	"github.com/anywaye/identity/internal/sessions"
	"github.com/anywaye/identity/internal/tenants"
	"github.com/anywaye/identity/internal/users"
)

var (
	ErrSocialEmailInUse = errors.New("that provider account's address already belongs to another account")

	ErrSocialNoProviders = errors.New("social login is not configured")

	// ErrSocialLinkConfirmationSent is the typed refusal the callback answers with
	// when an email proof is on its way. It is NOT a success and carries no session:
	// the connection is made only after the reader follows the link and the token is
	// confirmed. The HTTP layer maps it to 409 with code link_confirmation_sent.
	ErrSocialLinkConfirmationSent = errors.New("a confirmation link was sent to the address this provider reported")

	// ErrSocialLinkProofUnavailable means this deployment cannot send the proof, so
	// the callback keeps its original refusal rather than claiming a mail was sent.
	ErrSocialLinkProofUnavailable = errors.New("this deployment cannot send an account-link confirmation")

	// ErrSocialLinkTokenNotFound covers every way a presented confirmation can be
	// wrong: unknown, spent, expired, another flow's, or naming a different address
	// or provider identity. One answer for all of them, by design.
	ErrSocialLinkTokenNotFound = errors.New("no live social link confirmation matches that")
)

// SocialRegistry is the part of oauth.Registry this use case needs: the
// provider named in the URL. The redirect base arrives in the callback input
// from the state cookie, so the use case no longer reads it from the registry.
//
// It is an interface declared here, at the consumer, for the reason UserStore and
// SessionStore are: the use case is testable without a registry and without a
// network, and oauth is not this package's dependency on the way it is not the
// handlers' either.
type SocialRegistry interface {
	Lookup(name string) (oauth.Provider, error)
}

// SocialExchanger is the part of oauth.Client: the code-for-token exchange and the
// "who is this" call. Both are on one interface because a flow that can do one and
// not the other is a flow that either mints a session for nobody or never learns
// who it is minting one for.
type SocialExchanger interface {
	Exchange(ctx context.Context, p oauth.Provider, code, redirectBase string) (oauth.Tokens, error)
	Identity(ctx context.Context, p oauth.Provider, tokens oauth.Tokens) (oauth.Identity, error)
}

// SocialAccounts is the connected_accounts table, and it is keyed on (provider,
// provider_uid) and never on an address. See internal/oauth.Store for why, and
// oauth.ErrAlreadyLinked for the refusal a unique-index violation becomes.
type SocialAccounts interface {
	ByProviderUID(ctx context.Context, q db.Querier, tenantID id.UUID, provider, providerUID string) (oauth.Account, error)
	Create(ctx context.Context, q db.Querier, n oauth.NewAccount) (oauth.Account, error)
	RefreshTokens(ctx context.Context, q db.Querier, tenantID, accountID id.UUID, t oauth.StoredTokens) error
}

// SocialSealer seals a provider token for storage. The cipher is an interface here
// for one reason beyond testability: this package must never hold the key, and an
// interface it can only Seal through is a promise that it does not.
type SocialSealer interface {
	Seal(plaintext string) (string, error)
}

// SocialLinkProofSender sends the email proof for a connection the callback did
// NOT make. It is a recovery use case in production, and an interface here so a
// test can make delivery unavailable without a mailer or a database.
//
// A nil return means the proof was sent. An error matching
// ErrSocialLinkProofUnavailable means this deployment cannot send one, and the
// callback keeps its plain 409 instead.
type SocialLinkProofSender interface {
	SendSocialLinkProof(ctx context.Context, in SocialLinkProofInput) error
}

// SocialLinkProofInput is the exact set of facts the emailed token binds.
//
// The address is the one the provider verified, NOT an address a caller typed;
// provider and provider_uid name the identity being connected; the ciphertexts
// are the tokens sealed during the callback and needed by the confirmation's
// insert. Origin is the validated start origin from the state cookie, so the
// proof opens the connect screen of the app the sign-in began on. Nothing here
// is a role or a permission.
type SocialLinkProofInput struct {
	TenantID               id.UUID
	UserID                 id.UUID
	Email                  string
	Provider               string
	ProviderUID            string
	AccessTokenCiphertext  string
	RefreshTokenCiphertext string
	ProviderExpiresAt      *time.Time
	Origin                 string
}

// SocialLinkTokens is the slice of recovery_tokens the confirmation needs: the
// live lookup and the conditional spend. Declared here, at the consumer, for the
// reason SocialAccounts is: the take-over decision belongs in this use case and
// is testable without a database. The concrete *recovery.Store implements both
// methods, so there is no adapter that could disagree about the purpose.
type SocialLinkTokens interface {
	Live(ctx context.Context, q db.Querier, tenantID id.UUID, digest string, purpose recovery.Purpose, now time.Time) (recovery.Token, error)
	Consume(ctx context.Context, q db.Querier, tenantID, tokenID id.UUID, at time.Time) (bool, error)
}

// SocialLinkConfirmInput is the credential from the emailed link and the browser
// facts the session records. There is no password and no redirect: the token is
// the only credential, and the caller already owns the channel it arrived over.
type SocialLinkConfirmInput struct {
	Token     string
	UserAgent string
	IP        *netip.Addr
}

// SocialOption configures the optional social-link proof seam.
//
// It is an option rather than two more constructor arguments because a
// deployment with no mail path runs the same social service and must keep its
// original address-collision refusal. A service built without this option
// simply has no proof to send and no confirmation route to serve.
type SocialOption func(*SocialService)

// WithSocialLinkProof gives the social use case its proof sender and its token
// store. Both are required together: a sender with no store could send a proof
// nobody could confirm, and a store with no sender would be a second way to
// mint a token nobody was told about.
func WithSocialLinkProof(sender SocialLinkProofSender, tokens SocialLinkTokens) SocialOption {
	return func(s *SocialService) {
		s.linkSender = sender
		s.linkTokens = tokens
	}
}

// SocialService is the use case behind the two social-login routes.
//
// It borrows Service rather than duplicating it: the session minting, the
// second-factor decision and the personal-account provisioning are all questions
// about a LOCAL account, and they are the same questions Register and Login ask. A
// second implementation of "mint a session and clear the failure run in one
// transaction" is a second thing to get right.
type SocialService struct {
	auth     *Service
	registry SocialRegistry
	client   SocialExchanger
	store    SocialAccounts
	sealer   SocialSealer

	linkSender SocialLinkProofSender
	linkTokens SocialLinkTokens
}

// NewSocialService wires the social-login use case.
//
// auth is the ordinary auth service, not a copy of it: every write below goes
// through its transaction runner, its session store and its tenancy provisioner, so
// a user minted here is a user the rest of the service cannot tell apart from one
// registered with a password.
func NewSocialService(
	a *Service,
	registry SocialRegistry,
	client SocialExchanger,
	store SocialAccounts,
	sealer SocialSealer,
	opts ...SocialOption,
) *SocialService {
	s := &SocialService{auth: a, registry: registry, client: client, store: store, sealer: sealer}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// SocialCallbackInput is one completed provider round trip.
type SocialCallbackInput struct {
	Provider string
	Code     string

	// RedirectBase is the origin read from the state cookie, never from the
	// callback's query string. Empty means the flow started before this option
	// existed and the configured base applies.
	RedirectBase string

	LinkTo users.User

	UserAgent string
	IP        *netip.Addr
}

// Callback finishes a provider round trip and answers with whatever the caller
// needs next.
//
// IT RETURNS A LoginResult, not a social type of its own, and that is the second
// factor. The shape a caller gets here is decided by LoginResult.MFARequired and by
// nothing else, exactly as for a password login, which means an account with a
// confirmed second factor gets a CHALLENGE from a social callback and not a
// session. A social sign-in that minted a session for a two-factor account would be
// the single largest hole this file could have, and reusing the type is what makes
// it a hole somebody cannot add by accident: there is no field of this result from
// which a session can be had without the second factor having been presented.
func (s *SocialService) Callback(ctx context.Context, in SocialCallbackInput) (LoginResult, error) {
	if s.registry == nil {
		return LoginResult{}, ErrSocialNoProviders
	}

	provider, err := s.registry.Lookup(in.Provider)
	if err != nil {
		return LoginResult{}, err
	}

	tokens, err := s.client.Exchange(ctx, provider, in.Code, in.RedirectBase)
	if err != nil {
		return LoginResult{}, err
	}
	identity, err := s.client.Identity(ctx, provider, tokens)
	if err != nil {
		return LoginResult{}, err
	}

	sealed, err := s.seal(tokens)
	if err != nil {
		return LoginResult{}, err
	}

	if !in.LinkTo.ID.IsZero() {
		return s.link(ctx, provider, identity, sealed, in)
	}
	return s.signIn(ctx, provider, identity, sealed, in)
}

func (s *SocialService) seal(tokens oauth.Tokens) (oauth.StoredTokens, error) {
	access, err := s.sealer.Seal(tokens.AccessToken)
	if err != nil {
		return oauth.StoredTokens{}, fmt.Errorf("sealing a provider access token: %w", err)
	}

	out := oauth.StoredTokens{AccessTokenCiphertext: access, ExpiresAt: tokens.ExpiresAt}
	if tokens.RefreshToken == "" {
		return out, nil
	}
	refresh, err := s.sealer.Seal(tokens.RefreshToken)
	if err != nil {
		return oauth.StoredTokens{}, fmt.Errorf("sealing a provider refresh token: %w", err)
	}
	out.RefreshTokenCiphertext = refresh
	return out, nil
}

func (s *SocialService) signIn(
	ctx context.Context,
	provider oauth.Provider,
	identity oauth.Identity,
	sealed oauth.StoredTokens,
	in SocialCallbackInput,
) (LoginResult, error) {
	now := s.auth.clock.Now()

	account, err := s.store.ByProviderUID(ctx, s.auth.read.Queryer(), tenants.TenantIDFromContext(ctx), provider.Name, identity.ProviderUID)
	switch {
	case err == nil:
		return s.signInAs(ctx, account, sealed, in, now)

	case errors.Is(err, oauth.ErrNotFound):
		existing, err := s.auth.users.ByEmail(ctx, s.auth.read.Queryer(), tenants.TenantIDFromContext(ctx), identity.Email)
		switch {
		case err == nil:
			return s.proveEmail(ctx, existing, provider, identity, sealed, in)
		case errors.Is(err, users.ErrNotFound):
			return s.createAndSignIn(ctx, provider, identity, sealed, in, now)
		default:
			return LoginResult{}, fmt.Errorf("looking up a user by a provider's address: %w", err)
		}

	default:
		return LoginResult{}, fmt.Errorf("looking up a connected account: %w", err)
	}
}

// proveEmail is the signed-out collision path: a provider verified an address
// this service already knows, but its provider identity is not linked yet.
//
// AUTO-LINKING IS THE TAKEOVER THIS REPLACES. A callback alone proves only that
// the provider said the address; anybody who controls that provider identity can
// produce the same assertion. So the callback sends a one-use proof to the
// address and stops. The account owner clicking that link is the second fact,
// and ConfirmSocialLink is where the two become a connection.
//
// A deployment with no mail path keeps the original hard refusal: the callback
// never mints a token it cannot deliver, and never tells the caller a mail is on
// its way when none was sent. A caller with no proof sender at all is the same
// case — the service cannot do better than refuse.
func (s *SocialService) proveEmail(
	ctx context.Context,
	existing users.User,
	provider oauth.Provider,
	identity oauth.Identity,
	sealed oauth.StoredTokens,
	in SocialCallbackInput,
) (LoginResult, error) {
	if s.linkSender == nil {
		return LoginResult{}, ErrSocialEmailInUse
	}

	err := s.linkSender.SendSocialLinkProof(ctx, SocialLinkProofInput{
		TenantID:               tenants.TenantIDFromContext(ctx),
		UserID:                 existing.ID,
		Email:                  identity.Email,
		Provider:               provider.Name,
		ProviderUID:            identity.ProviderUID,
		AccessTokenCiphertext:  sealed.AccessTokenCiphertext,
		RefreshTokenCiphertext: sealed.RefreshTokenCiphertext,
		ProviderExpiresAt:      sealed.ExpiresAt,
		Origin:                 in.RedirectBase,
	})
	switch {
	case err == nil:
		return LoginResult{}, ErrSocialLinkConfirmationSent
	case errors.Is(err, ErrSocialLinkProofUnavailable), errors.Is(err, recovery.ErrNoMailer):
		return LoginResult{}, ErrSocialEmailInUse
	default:
		return LoginResult{}, fmt.Errorf("sending a social account link proof: %w", err)
	}
}

// ConfirmSocialLink spends the emailed proof, creates exactly one connected
// account, and mints the SAME session a password login would mint.
//
// THE BINDING IS RE-READ FROM THE ROW, NOT TRUSTED FROM THE REQUEST: the address,
// provider and provider uid travelled in the token the service mailed, and this
// method refuses a proof whose account address no longer matches the address it
// was issued for. A proof for one mailbox can never authorize another account,
// and a proof for one provider identity cannot link a different one.
//
// EVERY REFUSAL BEFORE THE SPEND LEAVES THE TOKEN LIVE, and the spend itself is a
// conditional UPDATE inside the same transaction as the account insert. A
// double-clicked link therefore creates one row and one session, and a failed
// insert rolls the spend back. A second factor or an unverified address is
// refused BEFORE the spend — this route is not a way around either gate.
func (s *SocialService) ConfirmSocialLink(ctx context.Context, in SocialLinkConfirmInput) (LoginResult, error) {
	if s.linkTokens == nil || in.Token == "" {
		return LoginResult{}, ErrSocialLinkTokenNotFound
	}

	now := s.auth.clock.Now()
	live, err := s.linkTokens.Live(ctx, s.auth.read.Queryer(), tenants.TenantIDFromContext(ctx),
		sessions.Digest(in.Token), recovery.PurposeSocialLink, now)
	if err != nil {
		if errors.Is(err, recovery.ErrTokenNotFound) {
			return LoginResult{}, ErrSocialLinkTokenNotFound
		}
		return LoginResult{}, fmt.Errorf("resolving a social link confirmation: %w", err)
	}

	address := live.SocialEmail
	if address == "" {
		address = live.Email
	}
	if live.UserID.IsZero() || address == "" || live.Provider == "" ||
		live.ProviderUID == "" || live.AccessTokenCiphertext == "" {
		return LoginResult{}, ErrSocialLinkTokenNotFound
	}

	user, err := s.auth.users.ByID(ctx, s.auth.read.Queryer(), live.UserID)
	if err != nil {
		if errors.Is(err, users.ErrNotFound) {
			return LoginResult{}, ErrSocialLinkTokenNotFound
		}
		return LoginResult{}, fmt.Errorf("looking up the subject of a social link confirmation: %w", err)
	}
	if user.Email != address || user.IsDisabled() {
		return LoginResult{}, ErrSocialLinkTokenNotFound
	}
	if s.auth.requireEmailVerification && !user.IsVerified() {
		return LoginResult{}, ErrSocialLinkTokenNotFound
	}
	required, err := s.auth.requiresSecondFactor(ctx, user.ID)
	if errors.Is(err, ErrNoSecondFactor) {
		required = false
	} else if err != nil {
		return LoginResult{}, fmt.Errorf("checking the subject's second factor: %w", err)
	}
	if required {
		return LoginResult{}, ErrSocialLinkTokenNotFound
	}

	err = s.auth.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		spent, err := s.linkTokens.Consume(ctx, q, tenants.TenantIDFromContext(ctx), live.ID, now)
		if err != nil {
			return err
		}
		if !spent {
			return ErrSocialLinkTokenNotFound
		}
		if _, err := s.store.Create(ctx, q, oauth.NewAccount{
			TenantID:               tenants.TenantIDFromContext(ctx),
			UserID:                 live.UserID,
			Provider:               live.Provider,
			ProviderUID:            live.ProviderUID,
			AccessTokenCiphertext:  live.AccessTokenCiphertext,
			RefreshTokenCiphertext: live.RefreshTokenCiphertext,
			ExpiresAt:              live.ProviderExpiresAt,
		}); err != nil {
			if errors.Is(err, oauth.ErrAlreadyLinked) {
				return ErrSocialLinkTokenNotFound
			}
			return fmt.Errorf("creating the confirmed social account link: %w", err)
		}
		return nil
	})
	if err != nil {
		return LoginResult{}, err
	}

	return s.auth.startLogin(ctx, user, LoginInput{UserAgent: in.UserAgent, IP: in.IP}, now)
}

func (s *SocialService) signInAs(
	ctx context.Context,
	account oauth.Account,
	sealed oauth.StoredTokens,
	in SocialCallbackInput,
	now time.Time,
) (LoginResult, error) {
	user, err := s.auth.users.ByID(ctx, s.auth.read.Queryer(), account.UserID)
	if err != nil {
		return LoginResult{}, fmt.Errorf("connected account %s names a user that does not exist: %w",
			account.ID, err)
	}

	if err := s.store.RefreshTokens(ctx, s.auth.read.Queryer(), tenants.TenantIDFromContext(ctx), account.ID, sealed); err != nil {
		return LoginResult{}, fmt.Errorf("writing a refreshed provider credential: %w", err)
	}

	return s.auth.startLogin(ctx, user, LoginInput{UserAgent: in.UserAgent, IP: in.IP}, now)
}

func (s *SocialService) createAndSignIn(
	ctx context.Context,
	provider oauth.Provider,
	identity oauth.Identity,
	sealed oauth.StoredTokens,
	in SocialCallbackInput,
	now time.Time,
) (LoginResult, error) {
	digest, err := s.unusablePassword()
	if err != nil {
		return LoginResult{}, err
	}

	var created users.User
	err = s.auth.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		u, err := s.auth.users.Create(ctx, q, users.CreateParams{
			TenantID:       tenants.TenantIDFromContext(ctx),
			Email:          identity.Email,
			PasswordDigest: digest,
		})
		if err != nil {
			return err
		}
		if err := s.auth.provisionTenancy(ctx, q, u); err != nil {
			return err
		}
		event, err := outbox.NewUserCreated(now, u.ID, u.Email, "")
		if err != nil {
			return err
		}
		if err := s.auth.events.Append(ctx, q, event); err != nil {
			return err
		}
		if _, err := s.store.Create(ctx, q, oauth.NewAccount{
			TenantID:               tenants.TenantIDFromContext(ctx),
			UserID:                 u.ID,
			Provider:               provider.Name,
			ProviderUID:            identity.ProviderUID,
			AccessTokenCiphertext:  sealed.AccessTokenCiphertext,
			RefreshTokenCiphertext: sealed.RefreshTokenCiphertext,
			ExpiresAt:              sealed.ExpiresAt,
		}); err != nil {
			return err
		}
		created = u
		return nil
	})
	if err != nil {
		return LoginResult{}, err
	}

	return s.auth.startLogin(ctx, created, LoginInput{UserAgent: in.UserAgent, IP: in.IP}, now)
}

func (s *SocialService) link(
	ctx context.Context,
	provider oauth.Provider,
	identity oauth.Identity,
	sealed oauth.StoredTokens,
	in SocialCallbackInput,
) (LoginResult, error) {
	owner := in.LinkTo

	existing, err := s.store.ByProviderUID(ctx, s.auth.read.Queryer(), tenants.TenantIDFromContext(ctx), provider.Name, identity.ProviderUID)
	switch {
	case err == nil:
		if existing.UserID != owner.ID {
			return LoginResult{}, oauth.ErrAlreadyLinked
		}
		if err := s.store.RefreshTokens(ctx, s.auth.read.Queryer(), tenants.TenantIDFromContext(ctx), existing.ID, sealed); err != nil {
			return LoginResult{}, fmt.Errorf("writing a re-consented provider credential: %w", err)
		}
		return LoginResult{User: RegisteredUser{ID: owner.ID, Email: owner.Email}}, nil

	case errors.Is(err, oauth.ErrNotFound):
		_, err := s.store.Create(ctx, s.auth.read.Queryer(), oauth.NewAccount{
			TenantID:               tenants.TenantIDFromContext(ctx),
			UserID:                 owner.ID,
			Provider:               provider.Name,
			ProviderUID:            identity.ProviderUID,
			AccessTokenCiphertext:  sealed.AccessTokenCiphertext,
			RefreshTokenCiphertext: sealed.RefreshTokenCiphertext,
			ExpiresAt:              sealed.ExpiresAt,
		})
		if err != nil {
			return LoginResult{}, err
		}
		return LoginResult{User: RegisteredUser{ID: owner.ID, Email: owner.Email}}, nil

	default:
		return LoginResult{}, fmt.Errorf("looking up a connected account: %w", err)
	}
}

func (s *SocialService) unusablePassword() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("reading random bytes for a social account's password: %w", err)
	}
	digest, err := s.auth.hasher.Hash(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return "", fmt.Errorf("hashing a social account's placeholder password: %w", err)
	}
	return digest, nil
}
