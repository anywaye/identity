package main

import (
	"context"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/recovery"
)

// socialLinkProof is the only translation between the social use case's proof
// input and the recovery use case's mint input. It lives here, in the wiring,
// because auth owns the take-over decision and recovery owns the token machine,
// and neither should import the other just to share a struct with four fields.
type socialLinkProof struct {
	recovery *recovery.Service
}

var _ auth.SocialLinkProofSender = socialLinkProof{}

func (a socialLinkProof) SendSocialLinkProof(ctx context.Context, in auth.SocialLinkProofInput) error {
	return a.recovery.MintSocialLink(ctx, recovery.MintSocialLinkInput{
		UserID:                 in.UserID,
		Email:                  in.Email,
		Provider:               in.Provider,
		ProviderUID:            in.ProviderUID,
		AccessTokenCiphertext:  in.AccessTokenCiphertext,
		RefreshTokenCiphertext: in.RefreshTokenCiphertext,
		ProviderExpiresAt:      in.ProviderExpiresAt,
		Origin:                 in.Origin,
	})
}

var _ auth.SocialLinkTokens = (*recovery.Store)(nil)
