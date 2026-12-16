package oidc

import (
	"errors"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/platform/id"
)

func TestValidateClientAudienceAcceptsTheShapeSessionTokensUse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		give string
		want string
	}{
		{name: "absent", give: "", want: ""},
		{name: "one resource", give: "gateway", want: "gateway"},
		{name: "hyphens and digits", give: "data-engine-2", want: "data-engine-2"},
		{name: "whitespace is trimmed", give: " gateway ", want: "gateway"},
		{name: "longest", give: "a" + strings.Repeat("b", 63), want: "a" + strings.Repeat("b", 63)},
		{name: "too long", give: "a" + strings.Repeat("b", 64)},
		{name: "leading digit", give: "1gateway"},
		{name: "uppercase", give: "Gateway"},
		{name: "underscore", give: "data_engine"},
		{name: "dots", give: "app.example.com"},
		{name: "path", give: "gateway/api"},
		{name: "wildcard", give: "*"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := ValidateClientAudience(tt.give)
			if tt.want == "" && tt.give != "" {
				if err == nil {
					t.Fatalf("ValidateClientAudience(%q) = %q, nil; want a refusal", tt.give, got)
				}
				var fieldErr *FieldError
				if !errors.As(err, &fieldErr) || fieldErr.Field != "audience" {
					t.Errorf("error = %v, want a FieldError on audience", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateClientAudience(%q): %v", tt.give, err)
			}
			if got != tt.want {
				t.Errorf("ValidateClientAudience(%q) = %q, want %q", tt.give, got, tt.want)
			}
		})
	}
}

func TestTheStorePreservesAClientAudienceAndTheDefaultIsEmpty(t *testing.T) {
	t.Parallel()

	f := newStoreFixture(t)

	tests := []struct {
		name     string
		audience string
	}{
		{name: "unset"},
		{name: "gateway", audience: "gateway"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := dbtest.BeginAccount(f.ctx, f.q(), f.account.String()); err != nil {
				t.Fatalf("beginning account %s: %v", f.account, err)
			}
			created, err := f.store.CreateClient(f.ctx, f.q(), CreateClientParams{
				AccountID:    f.account,
				ClientID:     "client-" + tt.name + "-that-is-long-enough-to-pass-the-check",
				Name:         "Anytalk",
				SecretDigest: SecretDigest("s3cret"),
				RedirectURIs: []string{"https://app.example.com/cb"},
				GrantTypes:   []string{GrantAuthorizationCode},
				Scopes:       []string{ScopeOpenID},
				Audience:     tt.audience,
				CreatedBy:    f.owner,
				CreatedAt:    storeTestNow,
			})
			if err != nil {
				t.Fatalf("CreateClient: %v", err)
			}
			if created.Audience != tt.audience {
				t.Errorf("created audience = %q, want %q", created.Audience, tt.audience)
			}

			loaded, err := f.store.ClientByClientID(f.ctx, f.q(), created.ClientID)
			if err != nil {
				t.Fatalf("ClientByClientID: %v", err)
			}
			if loaded.Audience != tt.audience {
				t.Errorf("loaded audience = %q, want %q", loaded.Audience, tt.audience)
			}
		})
	}
}

func TestTheAudienceColumnRefusesAShapeTheSessionTokenPatternWouldRefuse(t *testing.T) {
	t.Parallel()

	f := newStoreFixture(t)
	clientID, err := NewClientID()
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"Gateway", "1gateway", "data_engine", "a" + strings.Repeat("b", 64)} {
		_, err := f.store.CreateClient(f.ctx, f.q(), CreateClientParams{
			AccountID:    f.account,
			ClientID:     clientID,
			Name:         "Anytalk",
			SecretDigest: SecretDigest("s3cret"),
			RedirectURIs: []string{"https://app.example.com/cb"},
			GrantTypes:   []string{GrantAuthorizationCode},
			Scopes:       []string{ScopeOpenID},
			Audience:     bad,
			CreatedBy:    f.owner,
			CreatedAt:    storeTestNow,
		})
		if err == nil {
			t.Errorf("CreateClient with audience %q succeeded; the column's CHECK must refuse it", bad)
		}
	}
}

func TestAnAuthRequestAndARefreshTokenCarryTheAudienceAndAccountBinding(t *testing.T) {
	t.Parallel()

	f := newStoreFixture(t)
	client := f.mustCreateClient(t, f.account, f.owner)
	seeded, _ := f.seedAccount(t, "requested")
	accountID := seeded

	request, err := f.store.CreateAuthRequest(f.ctx, f.q(), NewAuthRequest{
		ClientRowID:         client.ID,
		RedirectURI:         "https://app.example.com/cb",
		ResponseType:        "code",
		Scopes:              []string{ScopeOpenID},
		CodeChallengeMethod: "S256",
		CreatedAt:           storeTestNow,
		ExpiresAt:           storeTestNow.Add(AuthRequestTTL),
		Audience:            "gateway",
		AccountID:           &accountID,
	})
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	if request.Audience != "gateway" {
		t.Errorf("request audience = %q, want gateway", request.Audience)
	}
	if request.AccountID == nil || *request.AccountID != accountID {
		t.Errorf("request account = %v, want %s", request.AccountID, accountID)
	}

	if err := f.store.CreateRefreshToken(f.ctx, f.q(), NewRefreshToken{
		ID:          id.MustNew(),
		ClientRowID: client.ID,
		Subject:     f.owner,
		TokenDigest: strings.Repeat("a", 64),
		Scopes:      []string{ScopeOpenID},
		IssuedAt:    storeTestNow,
		ExpiresAt:   storeTestNow.Add(RefreshTokenTTL),
		AccountID:   &accountID,
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}
	loaded, err := f.store.RefreshToken(f.ctx, f.q(), strings.Repeat("a", 64))
	if err != nil {
		t.Fatalf("RefreshToken: %v", err)
	}
	if loaded.AccountID == nil || *loaded.AccountID != accountID {
		t.Errorf("refresh account = %v, want %s", loaded.AccountID, accountID)
	}
}
