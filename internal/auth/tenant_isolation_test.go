package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/recovery"
	"github.com/anywaye/identity/internal/sessions"
	"github.com/anywaye/identity/internal/tenants"
	"github.com/anywaye/identity/internal/users"
)

func tenantContext(tenantID id.UUID) context.Context {
	return tenants.WithResolution(context.Background(), tenants.Resolution{
		Tenant: tenants.Tenant{ID: tenantID},
	})
}

func TestTheSameEmailInTwoTenantsCreatesTwoUsersAndTwoSessions(t *testing.T) {
	t.Parallel()

	tenantA, tenantB := id.MustNew(), id.MustNew()
	f := newFixture()

	first, err := f.svc.Register(tenantContext(tenantA), RegisterInput{
		Email: "shared@example.com", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("Register in tenant A: %v", err)
	}
	second, err := f.svc.Register(tenantContext(tenantB), RegisterInput{
		Email: "shared@example.com", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("Register in tenant B: %v", err)
	}
	if first.ID == second.ID {
		t.Fatalf("both tenants got user %s; the same email must be two separate people", first.ID)
	}
	if got := f.users.byEmail[emailKey(tenantA, "shared@example.com")].TenantID; got != tenantA {
		t.Errorf("tenant A user has tenant_id %s, want %s", got, tenantA)
	}
	if got := f.users.byEmail[emailKey(tenantB, "shared@example.com")].TenantID; got != tenantB {
		t.Errorf("tenant B user has tenant_id %s, want %s", got, tenantB)
	}

	loginA, err := f.svc.Login(tenantContext(tenantA), LoginInput{
		Email: "shared@example.com", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("Login in tenant A: %v", err)
	}
	loginB, err := f.svc.Login(tenantContext(tenantB), LoginInput{
		Email: "shared@example.com", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("Login in tenant B: %v", err)
	}
	if loginA.User.ID != first.ID || loginB.User.ID != second.ID {
		t.Errorf("login A got %s and login B got %s, want %s and %s",
			loginA.User.ID, loginB.User.ID, first.ID, second.ID)
	}
	if loginA.Token == "" || loginB.Token == "" || loginA.Token == loginB.Token {
		t.Fatal("each tenant must get its own session token")
	}

	minted := map[string]id.UUID{}
	for _, n := range f.sessions.minted {
		minted[n.TokenDigest] = n.TenantID
	}
	if minted[sessions.Digest(loginA.Token)] != tenantA || minted[sessions.Digest(loginB.Token)] != tenantB {
		t.Errorf("session tenant ids = %v, want %s and %s", minted, tenantA, tenantB)
	}
}

func TestASessionFromOneTenantIsRefusedInAnother(t *testing.T) {
	t.Parallel()

	tenantA, tenantB := id.MustNew(), id.MustNew()
	f := newFixture()
	for _, tenantID := range []id.UUID{tenantA, tenantB} {
		if _, err := f.svc.Register(tenantContext(tenantID), RegisterInput{
			Email: "shared@example.com", Password: "correct horse battery staple",
		}); err != nil {
			t.Fatalf("Register in %s: %v", tenantID, err)
		}
	}
	loginA, err := f.svc.Login(tenantContext(tenantA), LoginInput{
		Email: "shared@example.com", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("Login in tenant A: %v", err)
	}

	if _, err := f.svc.Authenticate(tenantContext(tenantA), loginA.Token); err != nil {
		t.Fatalf("Authenticate in tenant A: %v", err)
	}
	if _, err := f.svc.Authenticate(tenantContext(tenantB), loginA.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate in tenant B with A's session = %v, want ErrUnauthenticated", err)
	}
	if _, err := f.svc.ListSessions(tenantContext(tenantB), loginA.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("ListSessions in tenant B with A's session = %v, want ErrUnauthenticated", err)
	}
	if err := f.svc.Logout(tenantContext(tenantB), loginA.Token); err != nil {
		t.Errorf("Logout in tenant B with A's session = %v, want nil (no session deleted)", err)
	}
	// A's session is still live: B's logout could not have revoked it.
	if _, err := f.svc.Authenticate(tenantContext(tenantA), loginA.Token); err != nil {
		t.Errorf("B's logout revoked A's session: %v", err)
	}
	if err := f.svc.Logout(tenantContext(tenantA), loginA.Token); err != nil {
		t.Fatalf("Logout in tenant A: %v", err)
	}
	if _, err := f.svc.Authenticate(tenantContext(tenantA), loginA.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate after logout = %v, want ErrUnauthenticated", err)
	}
}

func TestTheSameGoogleUIDInTwoTenantsLinksToDifferentUsers(t *testing.T) {
	t.Parallel()

	tenantA, tenantB := id.MustNew(), id.MustNew()
	f := newSocialFixture(t, oauth.ProviderGoogle)
	f.client.tokens = oauth.Tokens{AccessToken: "access-token"}
	f.client.identity = oauth.Identity{ProviderUID: "shared-google-uid", Email: "shared@example.com"}

	first, err := f.svc.Callback(tenantContext(tenantA), SocialCallbackInput{
		Provider: oauth.ProviderGoogle, Code: "code-a", UserAgent: "browser-a",
	})
	if err != nil {
		t.Fatalf("Callback in tenant A: %v", err)
	}
	second, err := f.svc.Callback(tenantContext(tenantB), SocialCallbackInput{
		Provider: oauth.ProviderGoogle, Code: "code-b", UserAgent: "browser-b",
	})
	if err != nil {
		t.Fatalf("Callback in tenant B: %v", err)
	}
	if first.User.ID == second.User.ID {
		t.Fatalf("both tenants linked Google uid to user %s", first.User.ID)
	}
	if len(f.store.creates) != 2 {
		t.Fatalf("%d connected accounts created, want 2 (one per tenant)", len(f.store.creates))
	}
	if f.store.creates[0].TenantID != tenantA || f.store.creates[1].TenantID != tenantB {
		t.Errorf("connected account tenants = %s, %s; want %s, %s",
			f.store.creates[0].TenantID, f.store.creates[1].TenantID, tenantA, tenantB)
	}

	// A second sign-in with the same uid in each tenant resolves to the same
	// per-tenant user and never switches tenants.
	againA, err := f.svc.Callback(tenantContext(tenantA), SocialCallbackInput{
		Provider: oauth.ProviderGoogle, Code: "code-a2", UserAgent: "browser-a",
	})
	if err != nil {
		t.Fatalf("second Callback in tenant A: %v", err)
	}
	if againA.User.ID != first.User.ID {
		t.Errorf("second sign-in in tenant A got %s, want %s", againA.User.ID, first.User.ID)
	}
}

func TestASocialLinkProofFromOneTenantIsRefusedInAnother(t *testing.T) {
	t.Parallel()

	tenantA, tenantB := id.MustNew(), id.MustNew()
	f := newSocialFixture(t, oauth.ProviderGoogle)
	f.client.tokens = oauth.Tokens{AccessToken: "access-token"}
	f.client.identity = oauth.Identity{ProviderUID: "owner-uid", Email: "person@example.com"}
	owner, err := f.svc.Callback(tenantContext(tenantA), SocialCallbackInput{
		Provider: oauth.ProviderGoogle, Code: "code-owner", UserAgent: "browser",
	})
	if err != nil {
		t.Fatalf("creating the owner in tenant A: %v", err)
	}

	// The proof was minted in tenant A; confirming it in tenant B must refuse
	// before spending the token or creating a connected account.
	tokens := newFakeSocialLinkTokens(recovery.Token{
		TenantID:              tenantA,
		UserID:                owner.User.ID,
		Purpose:               recovery.PurposeSocialLink,
		SocialEmail:           "person@example.com",
		Provider:              oauth.ProviderGoogle,
		ProviderUID:           "proof-uid",
		AccessTokenCiphertext: "sealed",
	})
	sender := &fakeProofSender{}
	svc := f.withProof(sender, tokens)
	linksBefore := len(f.store.creates)

	if _, err := svc.ConfirmSocialLink(tenantContext(tenantB), SocialLinkConfirmInput{
		Token: "proof-token", UserAgent: "browser-b",
	}); !errors.Is(err, ErrSocialLinkTokenNotFound) {
		t.Errorf("ConfirmSocialLink in tenant B = %v, want ErrSocialLinkTokenNotFound", err)
	}
	if tokens.spends != 0 || len(f.store.creates) != linksBefore {
		t.Errorf("the cross-tenant confirmation spent the proof %d times and created %d links",
			tokens.spends, len(f.store.creates)-linksBefore)
	}

	if _, err := svc.ConfirmSocialLink(tenantContext(tenantA), SocialLinkConfirmInput{
		Token: "proof-token", UserAgent: "browser-a",
	}); err != nil {
		t.Errorf("ConfirmSocialLink in tenant A = %v, want success", err)
	}
}

func TestUserStoreScopesByEmailToItsTenant(t *testing.T) {
	t.Parallel()

	// Guard against a fakeUsers key that ignores tenant_id: two tenants with
	// the same address must never resolve to the same row.
	tenantA, tenantB := id.MustNew(), id.MustNew()
	f := newFixture()
	ctxA := tenantContext(tenantA)
	if _, err := f.svc.Register(ctxA, RegisterInput{Email: "same@example.com", Password: "correct horse"}); err != nil {
		t.Fatalf("Register A: %v", err)
	}
	got, err := f.users.ByEmail(context.Background(), f.uow.querier, tenantB, "same@example.com")
	if !errors.Is(err, users.ErrNotFound) {
		t.Errorf("ByEmail for tenant B = %+v, %v; want ErrNotFound", got, err)
	}
}
