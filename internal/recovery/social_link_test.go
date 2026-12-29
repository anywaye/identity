package recovery

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

type socialLinkTokenStore struct {
	created []NewToken
}

func (s *socialLinkTokenStore) Create(_ context.Context, _ db.Querier, n NewToken) (Token, error) {
	s.created = append(s.created, n)
	return Token{}, nil
}
func (s *socialLinkTokenStore) Live(context.Context, db.Querier, id.UUID, string, Purpose, time.Time) (Token, error) {
	return Token{}, ErrTokenNotFound
}
func (s *socialLinkTokenStore) LiveTarget(context.Context, db.Querier, id.UUID, string, Purpose, time.Time) (Token, error) {
	return Token{}, ErrTokenNotFound
}
func (s *socialLinkTokenStore) NewestLive(context.Context, db.Querier, id.UUID, id.UUID, Purpose, time.Time) (Token, error) {
	return Token{}, ErrTokenNotFound
}
func (s *socialLinkTokenStore) Consume(context.Context, db.Querier, id.UUID, id.UUID, time.Time) (bool, error) {
	return false, nil
}
func (s *socialLinkTokenStore) MintTarget(context.Context, db.Querier, id.UUID, id.UUID, string, time.Time) (Token, error) {
	return Token{}, ErrTokenNotFound
}
func (s *socialLinkTokenStore) ConsumeTarget(context.Context, db.Querier, id.UUID, id.UUID, time.Time) (Token, error) {
	return Token{}, ErrTokenNotFound
}

type inlineUOW struct{}

func (inlineUOW) Do(ctx context.Context, fn func(context.Context, db.Querier) error) error {
	return fn(ctx, nil)
}

func newSocialLinkService(tokens *socialLinkTokenStore, mailer Mailer) (*Service, *clock.Fake) {
	clk := clock.NewFake(issuedAt())
	return NewService(inlineUOW{}, db.Direct{}, tokens, nil, nil, nil, nil, mailer, nil, clk, nil), clk
}

func TestNoProofIsMintedWhenTheMailerIsNotReady(t *testing.T) {
	tokens := &socialLinkTokenStore{}
	mailer := &recordingMailer{readyErr: ErrNoMailer}
	svc, _ := newSocialLinkService(tokens, mailer)

	user, err := id.Parse("6f5d4c3b-2a19-4e8f-9c07-1b2d3e4f5061")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	err = svc.MintSocialLink(t.Context(), MintSocialLinkInput{
		UserID: user, Email: "owner@example.com", Provider: "github",
		ProviderUID: "uid", AccessTokenCiphertext: "sealed:access",
	})
	if !errors.Is(err, ErrNoMailer) {
		t.Fatalf("MintSocialLink error = %v, want ErrNoMailer when no mail can be sent", err)
	}
	if len(tokens.created) != 0 || mailer.count() != 0 {
		t.Errorf("a token was minted or a message sent on a deployment that cannot deliver")
	}
}

func TestTheMintedProofBindsTheAddressAndProviderIdentity(t *testing.T) {
	tokens := &socialLinkTokenStore{}
	mailer := &recordingMailer{}
	svc, clk := newSocialLinkService(tokens, mailer)

	user, err := id.Parse("6f5d4c3b-2a19-4e8f-9c07-1b2d3e4f5061")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	expiry := clk.Now().Add(SessionLinkTTL)
	err = svc.MintSocialLink(t.Context(), MintSocialLinkInput{
		UserID: user, Email: "Owner@Example.com", Provider: "github",
		ProviderUID: "uid-123", AccessTokenCiphertext: "sealed:access",
		RefreshTokenCiphertext: "sealed:refresh", ProviderExpiresAt: &expiry,
		Origin: "https://kawibot.com",
	})
	if err != nil {
		t.Fatalf("MintSocialLink: %v", err)
	}
	if len(tokens.created) != 1 {
		t.Fatalf("%d tokens minted, want one", len(tokens.created))
	}
	row := tokens.created[0]
	if row.Purpose != PurposeSocialLink || row.SocialEmail != "owner@example.com" ||
		row.Provider != "github" || row.ProviderUID != "uid-123" ||
		row.AccessTokenCiphertext != "sealed:access" || row.RefreshTokenCiphertext != "sealed:refresh" {
		t.Errorf("the minted row is %+v, want the exact address and provider identity bound", row)
	}
	if row.ExpiresAt.Sub(row.CreatedAt) != SessionLinkTTL {
		t.Errorf("the proof lives %s, want the ten minute %s", row.ExpiresAt.Sub(row.CreatedAt), SessionLinkTTL)
	}

	message := mailer.last(t)
	if message.To != "owner@example.com" || message.Provider != "github" || message.UserID != user ||
		message.Origin != "https://kawibot.com" {
		t.Errorf("the message is addressed to %q for %q (%s) with origin %q, want the owner, the provider and the start origin",
			message.To, message.Provider, message.UserID, message.Origin)
	}
	if !strings.Contains(message.Body, "github") || !strings.Contains(message.Body, "owner@example.com") {
		t.Errorf("the body does not name the provider and the address:\n%s", message.Body)
	}
	// The courier adapter reads the token from the indented line after the blank
	// line; a body with no such line would carry a link with nothing to redeem.
	_, after, found := strings.Cut(message.Body, "\n\n    ")
	if !found || strings.TrimSpace(strings.SplitN(after, "\n", 2)[0]) == "" {
		t.Errorf("the body carries no token on the adapter's marker line:\n%s", message.Body)
	}
}
