package recovery

import (
	"context"
	"fmt"
	"time"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/sessions"
	"github.com/anywaye/identity/internal/tenants"
	"github.com/anywaye/identity/internal/users"
)

// MintSocialLinkInput is the proof a signed-out social callback asks to send.
//
// IT NAMES FACTS AND NEVER A ROLE: the account whose address the provider
// verified, the exact address, and the exact provider identity. The two sealed
// ciphertexts ride along because the confirmation's transaction creates the
// connected_account row, and that row needs the tokens the callback just sealed.
// They are ciphertext, not the provider's raw credentials, and no method here
// decrypts them. Origin is the validated start origin carried from the social
// callback, so the mailer can point the link at that app's connect screen.
type MintSocialLinkInput struct {
	UserID                 id.UUID
	Email                  string
	Provider               string
	ProviderUID            string
	AccessTokenCiphertext  string
	RefreshTokenCiphertext string
	ProviderExpiresAt      *time.Time
	Origin                 string
}

// MintSocialLink mints and mails the proof that a provider identity may be
// connected to an existing account.
//
// THE MAILER IS CHECKED FIRST, AND NOTHING IS WRITTEN WHEN IT IS UNAVAILABLE.
// This is the same ordering RequestPasswordReset uses and for the same reason:
// a token minted without a delivery path is a credential that exists only in a
// database and can never reach the person it is supposed to prove. A callback
// that cannot send refuses the ordinary way instead, and no row is left behind.
//
// THE BINDING IS THE WHOLE VALUE OF THE ROW. Address, provider name and provider
// uid are written with the digest, so redemption can refuse a proof that was
// issued for a different address or a different provider identity — the email
// proves control of one mailbox for one connection, not a general power to link.
func (s *Service) MintSocialLink(ctx context.Context, in MintSocialLinkInput) error {
	if err := s.deliverable(ctx); err != nil {
		return err
	}

	email := users.NormalizeEmail(in.Email)
	if err := users.ValidateEmail(email); err != nil {
		return err
	}
	if in.UserID.IsZero() {
		return &users.FieldError{Field: "user_id", Code: users.CodeRequired}
	}
	if in.Provider == "" {
		return &users.FieldError{Field: "provider", Code: users.CodeRequired}
	}
	if in.ProviderUID == "" {
		return &users.FieldError{Field: "provider_uid", Code: users.CodeRequired}
	}
	if in.AccessTokenCiphertext == "" {
		return &users.FieldError{Field: "access_token_ciphertext", Code: users.CodeRequired}
	}

	now := s.clk.Now()
	token, digest, err := sessions.NewToken()
	if err != nil {
		return fmt.Errorf("recovery: minting a social link token: %w", err)
	}
	expiresAt := now.Add(SessionLinkTTL)

	if err := s.uow.Do(ctx, func(ctx context.Context, q db.Querier) error {
		_, err := s.tokens.Create(ctx, q, NewToken{
			TenantID:               tenants.TenantIDFromContext(ctx),
			UserID:                 in.UserID,
			Purpose:                PurposeSocialLink,
			Digest:                 digest,
			SocialEmail:            email,
			Provider:               in.Provider,
			ProviderUID:            in.ProviderUID,
			AccessTokenCiphertext:  in.AccessTokenCiphertext,
			RefreshTokenCiphertext: in.RefreshTokenCiphertext,
			ProviderExpiresAt:      in.ProviderExpiresAt,
			CreatedAt:              now,
			ExpiresAt:              expiresAt,
		})
		return err
	}); err != nil {
		return err
	}

	return s.send(ctx, messageSocialLink, messageData{
		Email:    email,
		Provider: in.Provider,
		Token:    token,
		Expiry:   expiresAt,
		To:       email,
		UserID:   in.UserID,
		Origin:   in.Origin,
	})
}
