package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/recovery"
	"github.com/anywaye/identity/internal/tenants"
	"github.com/anywaye/identity/internal/users"
)

type fakeProofSender struct {
	calls []SocialLinkProofInput
	err   error
}

func (f *fakeProofSender) SendSocialLinkProof(_ context.Context, in SocialLinkProofInput) error {
	f.calls = append(f.calls, in)
	return f.err
}

type fakeSocialLinkTokens struct {
	live     recovery.Token
	liveErr  error
	spends   int
	spendOK  bool
	spendErr error
	lookedUp []string
}

func newFakeSocialLinkTokens(t recovery.Token) *fakeSocialLinkTokens {
	return &fakeSocialLinkTokens{live: t, spendOK: true}
}

func (f *fakeSocialLinkTokens) Live(_ context.Context, _ db.Querier, tenantID id.UUID, digest string, purpose recovery.Purpose, _ time.Time) (recovery.Token, error) {
	f.lookedUp = append(f.lookedUp, digest+"\x00"+string(purpose))
	if !f.live.TenantID.IsZero() && f.live.TenantID != tenantID {
		return recovery.Token{}, recovery.ErrTokenNotFound
	}
	return f.live, f.liveErr
}

func (f *fakeSocialLinkTokens) Consume(_ context.Context, _ db.Querier, _ id.UUID, _ id.UUID, _ time.Time) (bool, error) {
	f.spends++
	return f.spendOK, f.spendErr
}

func (f *socialFixture) withProof(sender SocialLinkProofSender, tokens SocialLinkTokens) *SocialService {
	f.t.Helper()
	return NewSocialService(f.auth.svc, f.registry, f.client, f.store, f.sealer,
		WithSocialLinkProof(sender, tokens))
}

func TestACallbackSendsAnEmailProofInsteadOfAutoLinking(t *testing.T) {
	t.Parallel()

	f := newSocialFixture(t, oauth.ProviderGoogle)
	victim := f.linkOwner("victim@example.com")
	tokens := newFakeSocialLinkTokens(recovery.Token{})
	sender := &fakeProofSender{}

	svc := f.withProof(sender, tokens)
	f.client.tokens = oauth.Tokens{AccessToken: "access-code", RefreshToken: "refresh-code"}
	f.client.identity = oauth.Identity{ProviderUID: "attacker-uid", Email: "victim@example.com"}
	got, err := svc.Callback(context.Background(), SocialCallbackInput{
		Provider: oauth.ProviderGoogle, Code: "attacker-code", UserAgent: "test-agent", IP: socialIP(),
	})

	if !errors.Is(err, ErrSocialLinkConfirmationSent) {
		t.Fatalf("Callback error = %v, want ErrSocialLinkConfirmationSent: the callback must stop "+
			"and say a proof was sent, never link on the callback alone", err)
	}
	if got.Token != "" || f.sessionsMinted() != 0 {
		t.Errorf("a session was minted before the email was confirmed")
	}
	if len(f.store.creates) != 0 {
		t.Errorf("%d connected accounts created before confirmation; creating one IS the takeover", len(f.store.creates))
	}
	if len(sender.calls) != 1 {
		t.Fatalf("the proof sender was called %d times, want once", len(sender.calls))
	}
	proof := sender.calls[0]
	if proof.UserID != victim.ID || proof.Email != "victim@example.com" ||
		proof.Provider != oauth.ProviderGoogle || proof.ProviderUID != "attacker-uid" {
		t.Errorf("the proof is bound to %+v, want the victim's address and the exact provider identity", proof)
	}
	if proof.AccessTokenCiphertext != "sealed:access-code" || proof.RefreshTokenCiphertext != "sealed:refresh-code" {
		t.Errorf("the proof carries %q/%q, want the sealed tokens from this callback",
			proof.AccessTokenCiphertext, proof.RefreshTokenCiphertext)
	}
}

func TestTheStartOriginReachesTheSocialLinkProof(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		base   string
		origin string
	}{
		{"a validated kawibot start origin", "https://kawibot.com", "https://kawibot.com"},
		{"a validated anywaye start origin", "https://anywaye.com", "https://anywaye.com"},
		{"no carried origin", "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newSocialFixture(t, oauth.ProviderGoogle)
			f.linkOwner("victim@example.com")
			sender := &fakeProofSender{}
			svc := f.withProof(sender, newFakeSocialLinkTokens(recovery.Token{}))

			f.client.identity = oauth.Identity{ProviderUID: "attacker-uid", Email: "victim@example.com"}
			_, err := svc.Callback(context.Background(), SocialCallbackInput{
				Provider: oauth.ProviderGoogle, Code: "attacker-code",
				RedirectBase: tc.base, UserAgent: "test-agent", IP: socialIP(),
			})
			if !errors.Is(err, ErrSocialLinkConfirmationSent) {
				t.Fatalf("Callback error = %v, want ErrSocialLinkConfirmationSent", err)
			}
			if len(sender.calls) != 1 {
				t.Fatalf("the proof sender was called %d times, want once", len(sender.calls))
			}
			if got := sender.calls[0].Origin; got != tc.origin {
				t.Errorf("proof.Origin = %q, want %q — the start origin decides which "+
					"app's connect screen the proof email opens", got, tc.origin)
			}
		})
	}
}

func TestNoMailPathKeepsTheOriginalHardRefusal(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		sender SocialLinkProofSender
	}{
		{name: "no proof seam at all", sender: nil},
		{name: "mailer unavailable", sender: &fakeProofSender{err: ErrSocialLinkProofUnavailable}},
		{name: "courier has no mailer", sender: &fakeProofSender{err: recovery.ErrNoMailer}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSocialFixture(t, oauth.ProviderGoogle)
			f.linkOwner("victim@example.com")
			svc := f.withProof(tc.sender, newFakeSocialLinkTokens(recovery.Token{}))

			f.client.identity = oauth.Identity{ProviderUID: "attacker-uid", Email: "victim@example.com"}
			got, err := svc.Callback(context.Background(), SocialCallbackInput{
				Provider: oauth.ProviderGoogle, Code: "attacker-code", UserAgent: "test-agent", IP: socialIP(),
			})

			if !errors.Is(err, ErrSocialEmailInUse) {
				t.Fatalf("Callback error = %v, want the plain ErrSocialEmailInUse when no mail "+
					"can be sent; claiming a proof was sent would strand the user", err)
			}
			if got.Token != "" || f.sessionsMinted() != 0 || len(f.store.creates) != 0 {
				t.Errorf("a refusal minted a session or a link")
			}
		})
	}
}

func confirmedToken(t *testing.T, user users.User) recovery.Token {
	t.Helper()
	return recovery.Token{
		ID:                    id.UUID{},
		UserID:                user.ID,
		Purpose:               recovery.PurposeSocialLink,
		SocialEmail:           user.Email,
		Provider:              oauth.ProviderGoogle,
		ProviderUID:           "confirmed-uid",
		AccessTokenCiphertext: "sealed:access-code",
	}
}

func TestConfirmingAProofCreatesOneLinkAndTheOrdinarySession(t *testing.T) {
	t.Parallel()

	f := newSocialFixture(t, oauth.ProviderGoogle)
	owner := f.linkOwner("owner@example.com")
	tok := confirmedToken(t, owner)
	parsed, parseErr := id.Parse("6f5d4c3b-2a19-4e8f-9c07-1b2d3e4f5061")
	if parseErr != nil {
		t.Fatalf("Parse: %v", parseErr)
	}
	tok.ID = parsed
	tokens := newFakeSocialLinkTokens(tok)
	svc := f.withProof(&fakeProofSender{}, tokens)

	got, err := svc.ConfirmSocialLink(context.Background(), SocialLinkConfirmInput{
		Token: "the-mailed-token", UserAgent: "test-agent", IP: socialIP(),
	})
	if err != nil {
		t.Fatalf("ConfirmSocialLink: %v", err)
	}
	if got.Token == "" || got.ExpiresAt.IsZero() {
		t.Fatalf("the confirmation returned %+v, want the same {token, expires_at} a password login returns", got)
	}
	if len(f.store.creates) != 1 {
		t.Fatalf("%d connected accounts created, want exactly one", len(f.store.creates))
	}
	link := f.store.creates[0]
	if link.UserID != owner.ID || link.Provider != oauth.ProviderGoogle ||
		link.ProviderUID != "confirmed-uid" || link.AccessTokenCiphertext != "sealed:access-code" {
		t.Errorf("the created link is %+v, want the account/provider/uid bound in the proof", link)
	}
	if tokens.spends != 1 {
		t.Errorf("the token was spent %d times, want once", tokens.spends)
	}
	if f.sessionsMinted() != 1 {
		t.Errorf("%d sessions minted, want one", f.sessionsMinted())
	}
}

func TestAProofForAnotherAddressOrAlreadyLinkedIdentityIsRefused(t *testing.T) {
	t.Parallel()

	t.Run("another address", func(t *testing.T) {
		f := newSocialFixture(t, oauth.ProviderGoogle)
		owner := f.linkOwner("owner@example.com")
		tok := confirmedToken(t, owner)
		tok.SocialEmail = "somebody-else@example.com"
		tokens := newFakeSocialLinkTokens(tok)
		svc := f.withProof(&fakeProofSender{}, tokens)

		got, err := svc.ConfirmSocialLink(context.Background(), SocialLinkConfirmInput{Token: "t"})
		if !errors.Is(err, ErrSocialLinkTokenNotFound) {
			t.Fatalf("ConfirmSocialLink error = %v, want ErrSocialLinkTokenNotFound: a proof for "+
				"one mailbox must not confirm a connection on another account", err)
		}
		if got.Token != "" || len(f.store.creates) != 0 || f.sessionsMinted() != 0 || tokens.spends != 0 {
			t.Errorf("a refused proof spent the token, created a link or minted a session")
		}
	})

	t.Run("the provider identity already belongs to another user", func(t *testing.T) {
		f := newSocialFixture(t, oauth.ProviderGoogle)
		owner := f.linkOwner("owner@example.com")
		other := f.linkOwner("other@example.com")
		f.store.rows[accountKey(tenants.DefaultTenantID(), oauth.ProviderGoogle, "confirmed-uid")] = oauth.Account{
			UserID: other.ID, Provider: oauth.ProviderGoogle, ProviderUID: "confirmed-uid",
		}
		tokens := newFakeSocialLinkTokens(confirmedToken(t, owner))
		svc := f.withProof(&fakeProofSender{}, tokens)

		_, err := svc.ConfirmSocialLink(context.Background(), SocialLinkConfirmInput{Token: "t"})
		if !errors.Is(err, ErrSocialLinkTokenNotFound) {
			t.Fatalf("ConfirmSocialLink error = %v, want ErrSocialLinkTokenNotFound: the proof must "+
				"not reassign an identity that already belongs to another account", err)
		}
		if row := f.store.rows[accountKey(tenants.DefaultTenantID(), oauth.ProviderGoogle, "confirmed-uid")]; row.UserID != other.ID {
			t.Errorf("the proof reassigned an identity that belongs to another user: %+v", row)
		}
		if f.sessionsMinted() != 0 {
			t.Errorf("a refused proof minted a session")
		}
	})
}

func TestTheProofDecidesWhichProviderIdentityGetsLinked(t *testing.T) {
	t.Parallel()

	f := newSocialFixture(t, oauth.ProviderGoogle, oauth.ProviderGitHub)
	owner := f.linkOwner("owner@example.com")
	tok := confirmedToken(t, owner)
	tok.Provider = oauth.ProviderGitHub
	tok.ProviderUID = "github-uid"
	tokens := newFakeSocialLinkTokens(tok)
	svc := f.withProof(&fakeProofSender{}, tokens)

	if _, err := svc.ConfirmSocialLink(context.Background(), SocialLinkConfirmInput{Token: "t"}); err != nil {
		t.Fatalf("ConfirmSocialLink: %v", err)
	}
	if len(f.store.creates) != 1 {
		t.Fatalf("%d links created, want one", len(f.store.creates))
	}
	link := f.store.creates[0]
	if link.Provider != oauth.ProviderGitHub || link.ProviderUID != "github-uid" {
		t.Errorf("the link is %+v, want the provider and uid carried by the proof — the caller "+
			"supplied no provider, so the token is the only place it can come from", link)
	}
}

func TestAConfirmedProofCannotBeUsedTwice(t *testing.T) {
	t.Parallel()

	f := newSocialFixture(t, oauth.ProviderGoogle)
	owner := f.linkOwner("owner@example.com")
	tokens := newFakeSocialLinkTokens(confirmedToken(t, owner))
	tokens.spendOK = false
	svc := f.withProof(&fakeProofSender{}, tokens)

	got, err := svc.ConfirmSocialLink(context.Background(), SocialLinkConfirmInput{Token: "already-spent"})
	if !errors.Is(err, ErrSocialLinkTokenNotFound) {
		t.Fatalf("ConfirmSocialLink error = %v, want ErrSocialLinkTokenNotFound when the conditional "+
			"spend lost the race", err)
	}
	if got.Token != "" || len(f.store.creates) != 0 || f.sessionsMinted() != 0 {
		t.Errorf("a spent proof still created a link or a session")
	}
}
