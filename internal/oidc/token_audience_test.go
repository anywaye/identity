package oidc

import (
	"context"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

func TestGetAudienceIsTheResourceOnlyWhenTheClientRegisteredOne(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		audience string
		want     string
	}{
		{name: "generic client", want: "client"},
		{name: "gateway client", audience: "gateway", want: "gateway"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := (&AuthRequest{ClientID: "client", Audience: tt.audience}).GetAudience()
			if len(got) != 1 || got[0] != tt.want {
				t.Errorf("GetAudience() = %v, want [%s]", got, tt.want)
			}
		})
	}
}

func TestRequestedAccountIDReachesTheStoredAuthRequest(t *testing.T) {
	t.Parallel()

	f := newStoreFixture(t)
	s := NewStorage(f.store, NewProfileReader(), nil, nil, clock.System{}, f.querier, PathLogin)
	client := f.mustCreateClient(t, f.account, f.owner)

	tests := []struct {
		name string
		with bool
	}{
		{name: "no account requested"},
		{name: "an account requested", with: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.with {
				ctx = WithAuthorizationAccountID(ctx, f.account)
			}
			created, err := s.CreateAuthRequest(ctx, &oidc.AuthRequest{
				ClientID:            client.ClientID,
				RedirectURI:         "https://app.example.com/cb",
				ResponseType:        oidc.ResponseTypeCode,
				Scopes:              []string{ScopeOpenID},
				CodeChallenge:       "a-challenge",
				CodeChallengeMethod: oidc.CodeChallengeMethodS256,
			}, "")
			if err != nil {
				t.Fatalf("CreateAuthRequest: %v", err)
			}
			request, ok := created.(*AuthRequest)
			if !ok {
				t.Fatalf("CreateAuthRequest returned %T, want *AuthRequest", created)
			}
			if tt.with {
				if request.AccountID == nil || *request.AccountID != f.account {
					t.Errorf("request account = %v, want %s", request.AccountID, f.account)
				}
			} else if request.AccountID != nil {
				t.Errorf("request account = %s, want none", request.AccountID)
			}
			if request.Audience != "" {
				t.Errorf("a client with no audience stored %q", request.Audience)
			}
		})
	}
}

func TestThePrivateClaimsCarryTheAccountBindingAndKeepTheExistingClaims(t *testing.T) {
	t.Parallel()

	accountID := id.MustNew()
	subject := id.MustNew()
	s := NewStorage(nil, accountProfiles{accountID: accountID}, nil, nil, testClock{}, markerQuerier{}, PathLogin)

	tests := []struct {
		name        string
		request     op.TokenRequest
		wantAccount bool
	}{
		{
			name:        "an auth request with an account",
			request:     &AuthRequest{ClientID: "client", Subject: &subject, Audience: "gateway", AccountID: &accountID},
			wantAccount: true,
		},
		{name: "an auth request without an account", request: &AuthRequest{ClientID: "client", Subject: &subject}},
		{
			name:        "a refresh request with an account",
			request:     &refreshRequest{clientID: "client", audience: "gateway", row: RefreshToken{Subject: subject, AccountID: &accountID}},
			wantAccount: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			claims, err := s.GetPrivateClaimsFromRequest(context.Background(), tt.request, []string{ScopeOpenID, ScopeAccounts})
			if err != nil {
				t.Fatalf("GetPrivateClaimsFromRequest: %v", err)
			}
			if got, present := claims["account_id"]; present != tt.wantAccount {
				t.Errorf("account_id = %v (present %v), want present %v", got, present, tt.wantAccount)
			} else if present && got != accountID.String() {
				t.Errorf("account_id = %v, want %s", got, accountID)
			}
			if claims["scope"] != "accounts openid" {
				t.Errorf("scope claim = %v, want the sorted scope string", claims["scope"])
			}
			if claims[ClaimAccounts] == nil {
				t.Errorf("the accounts claim was lost: %v", claims)
			}
		})
	}
}

func TestACodeForANonMemberIsNotRedeemable(t *testing.T) {
	t.Parallel()

	f := newStoreFixture(t)
	s := NewStorage(f.store, NewProfileReader(), nil, nil, clock.System{}, f.querier, PathLogin)
	client := f.mustCreateClient(t, f.account, f.owner)
	other := id.MustNew()
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO accounts (id, name, slug) VALUES ($1, $2, $3)`,
		other, "Other account", "other-"+other.String()[:8]); err != nil {
		t.Fatalf("seeding another account: %v", err)
	}

	tests := []struct {
		name      string
		accountID *id.UUID
		member    bool
		wantErr   bool
	}{
		{name: "no account requested"},
		{name: "a member of the requested account", accountID: &f.account, member: true},
		{name: "a non-member", accountID: &other, wantErr: true},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.accountID != nil {
				ctx = WithAuthorizationAccountID(ctx, *tt.accountID)
			}
			created, err := s.CreateAuthRequest(ctx, &oidc.AuthRequest{
				ClientID:            client.ClientID,
				RedirectURI:         "https://app.example.com/cb",
				ResponseType:        oidc.ResponseTypeCode,
				Scopes:              []string{ScopeOpenID},
				CodeChallenge:       "a-challenge",
				CodeChallengeMethod: oidc.CodeChallengeMethodS256,
			}, "")
			if err != nil {
				t.Fatalf("CreateAuthRequest: %v", err)
			}
			request := created.(*AuthRequest)
			if err := s.CompleteLogin(ctx, request.GetID(), f.owner); err != nil {
				t.Fatalf("CompleteLogin: %v", err)
			}
			if tt.member {
				if err := dbtest.BeginAccount(f.ctx, f.pool, tt.accountID.String()); err != nil {
					t.Fatalf("beginning account %s: %v", *tt.accountID, err)
				}
				if _, err := f.pool.Exec(f.ctx,
					`INSERT INTO account_users (account_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING`,
					*tt.accountID, f.owner); err != nil {
					t.Fatalf("seeding membership: %v", err)
				}
			}

			code := "code-value-" + string(rune('a'+i))
			if err := s.SaveAuthCode(ctx, request.GetID(), code); err != nil {
				t.Fatalf("SaveAuthCode: %v", err)
			}
			_, err = s.AuthRequestByCode(ctx, code)
			if tt.wantErr != (err != nil) {
				t.Fatalf("AuthRequestByCode error = %v, want error %v", err, tt.wantErr)
			}
		})
	}
}

func TestARefreshTokenKeepsTheAudienceAndRevalidatesTheAccountBinding(t *testing.T) {
	t.Parallel()

	f := newStoreFixture(t)
	s := NewStorage(f.store, NewProfileReader(), nil, nil, clock.System{}, f.querier, PathLogin)
	client := f.mustCreateClient(t, f.account, f.owner)
	// The audience is read from the live registration; only the account is
	// carried on the refresh row, because only the account was client-chosen.
	if _, err := f.pool.Exec(f.ctx, `UPDATE oidc_clients SET audience = 'gateway' WHERE id = $1`, client.ID); err != nil {
		t.Fatalf("setting the client audience: %v", err)
	}
	if err := dbtest.BeginAccount(f.ctx, f.pool, f.account.String()); err != nil {
		t.Fatalf("beginning account %s: %v", f.account, err)
	}
	if _, err := f.pool.Exec(f.ctx,
		`INSERT INTO account_users (account_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING`,
		f.account, f.owner); err != nil {
		t.Fatalf("seeding membership: %v", err)
	}

	seed := func(t *testing.T, value string, accountID *id.UUID) {
		t.Helper()
		if err := f.store.CreateRefreshToken(f.ctx, f.q(), NewRefreshToken{
			ID:          id.MustNew(),
			ClientRowID: client.ID,
			Subject:     f.owner,
			TokenDigest: SecretDigest(value),
			Scopes:      []string{ScopeOpenID},
			AccountID:   accountID,
			IssuedAt:    clock.System{}.Now(),
			ExpiresAt:   clock.System{}.Now().Add(RefreshTokenTTL),
		}); err != nil {
			t.Fatalf("CreateRefreshToken: %v", err)
		}
	}

	seed(t, "member-refresh", &f.account)
	request, err := s.TokenRequestByRefreshToken(f.ctx, "member-refresh")
	if err != nil {
		t.Fatalf("TokenRequestByRefreshToken for a member: %v", err)
	}
	if got := request.GetAudience(); len(got) != 1 || got[0] != "gateway" {
		t.Errorf("refresh audience = %v, want [gateway]", got)
	}
	claims, err := s.GetPrivateClaimsFromRequest(f.ctx, request, request.GetScopes())
	if err != nil {
		t.Fatalf("refresh claims: %v", err)
	}
	if claims["account_id"] != f.account.String() {
		t.Errorf("refresh account_id = %v, want %s", claims["account_id"], f.account)
	}

	// Remove the membership, then present a fresh token: a refresh is a new
	// authorization decision, not a replay of the one made at code exchange.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM account_users WHERE account_id = $1 AND user_id = $2`, f.account, f.owner); err != nil {
		t.Fatalf("removing membership: %v", err)
	}
	seed(t, "former-member-refresh", &f.account)
	if _, err := s.TokenRequestByRefreshToken(f.ctx, "former-member-refresh"); err == nil {
		t.Fatal("a former member refreshed successfully; the binding was not revalidated")
	}
}

type accountProfiles struct{ accountID id.UUID }

func (p accountProfiles) Profile(_ context.Context, _ db.Querier, userID id.UUID) (Profile, error) {
	return Profile{
		UserID:   userID,
		Accounts: []Membership{{AccountID: p.accountID, Role: "member"}},
	}, nil
}
