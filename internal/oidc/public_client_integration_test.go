package oidc

import (
	"github.com/anywaye/identity/internal/platform/dbtest"
	"slices"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
)

func publicClientFixture(t *testing.T) (storeFixture, *Service) {
	t.Helper()

	f := newStoreFixture(t)
	store := NewStore(f.pool)
	svc := NewService(
		db.TxRunner{Pool: f.pool},
		store,
		outbox.NewStore(f.pool),
		nil, // Register and AllowedOrigins do not revoke tokens.
		clock.System{},
		db.Direct{Pool: f.pool},
	)
	return f, svc
}

func publicRegisterInput(f storeFixture) RegisterInput {
	return RegisterInput{
		AccountID:    f.account,
		RegisteredBy: f.owner,
		Name:         "Native product",
		RedirectURIs: []string{"http://127.0.0.1:3000/cb"},
		GrantTypes:   []string{GrantAuthorizationCode},
		Scopes:       []string{ScopeOpenID, ScopeEmail},
	}
}

func TestRegisterAPublicClientMintsNoSecret(t *testing.T) {
	t.Parallel()

	f, svc := publicClientFixture(t)
	in := publicRegisterInput(f)
	in.TokenEndpointAuthMethod = AuthMethodNone
	in.AllowedOrigins = []string{"http://127.0.0.1:3000", "https://native.example.com"}

	if err := dbtest.BeginAccount(t.Context(), f.pool, in.AccountID.String()); err != nil {
		t.Fatalf("beginning account %s: %v", in.AccountID, err)
	}
	registered, err := svc.Register(t.Context(), in)
	if err != nil {
		t.Fatalf("registering a public client: %v", err)
	}
	if registered.Secret != "" {
		t.Error("the 201 would carry a secret for a client that cannot keep one")
	}
	if registered.Client.SecretDigest != "" {
		t.Errorf("the row carries a digest %q; a public client must have none", registered.Client.SecretDigest)
	}
	if registered.Client.TokenEndpointAuthMethod != AuthMethodNone {
		t.Errorf("auth method = %q, want none", registered.Client.TokenEndpointAuthMethod)
	}
	if !slices.Equal(registered.Client.AllowedOrigins, []string{"http://127.0.0.1:3000", "https://native.example.com"}) {
		t.Errorf("allowed origins = %q", registered.Client.AllowedOrigins)
	}

	// The database, not just the Go projection, says there is no secret.
	var isNull bool
	var method string
	if err := f.pool.QueryRow(t.Context(),
		`SELECT secret_digest IS NULL, token_endpoint_auth_method FROM oidc_clients WHERE id = $1`,
		registered.Client.ID,
	).Scan(&isNull, &method); err != nil {
		t.Fatalf("reading the stored row: %v", err)
	}
	if !isNull {
		t.Error("secret_digest is not SQL NULL for a public client")
	}
	if method != AuthMethodNone {
		t.Errorf("stored auth method = %q, want none", method)
	}

	// Presenting a made-up secret for a public client is a refusal, not a
	// successful authentication of a client that never held one.
	storage := &Storage{store: NewStore(f.pool), read: db.Direct{Pool: f.pool}}
	if err := storage.AuthorizeClientIDSecret(t.Context(), registered.Client.ClientID, "a-secret-nobody-knows"); err == nil {
		t.Error("a public client was authenticated with a client secret")
	}
}

func TestRegisterConfidentialClientKeepsItsSecretAndGetsNoOrigins(t *testing.T) {
	t.Parallel()

	f, svc := publicClientFixture(t)

	in := publicRegisterInput(f)
	if err := dbtest.BeginAccount(t.Context(), f.pool, in.AccountID.String()); err != nil {
		t.Fatalf("beginning account %s: %v", in.AccountID, err)
	}
	registered, err := svc.Register(t.Context(), in)
	if err != nil {
		t.Fatalf("registering a confidential client: %v", err)
	}
	if registered.Secret == "" {
		t.Error("a confidential client was minted with no secret")
	}
	if registered.Client.SecretDigest == "" {
		t.Error("a confidential client's digest is missing")
	}
	if registered.Client.TokenEndpointAuthMethod != AuthMethodBasic {
		t.Errorf("auth method = %q, want client_secret_basic", registered.Client.TokenEndpointAuthMethod)
	}
	if len(registered.Client.AllowedOrigins) != 0 {
		t.Errorf("allowed origins = %q, want none", registered.Client.AllowedOrigins)
	}
}

func TestActiveOriginsIsTheUnionOfLiveRegistrations(t *testing.T) {
	t.Parallel()

	f, svc := publicClientFixture(t)

	first := publicRegisterInput(f)
	first.Name = "First"
	first.AllowedOrigins = []string{"https://a.example.com", "https://shared.example.com"}
	if err := dbtest.BeginAccount(t.Context(), f.pool, first.AccountID.String()); err != nil {
		t.Fatalf("beginning account %s: %v", first.AccountID, err)
	}
	if _, err := svc.Register(t.Context(), first); err != nil {
		t.Fatalf("registering the first client: %v", err)
	}

	second := publicRegisterInput(f)
	second.Name = "Second"
	second.AllowedOrigins = []string{"https://shared.example.com", "https://b.example.com"}
	if err := dbtest.BeginAccount(t.Context(), f.pool, second.AccountID.String()); err != nil {
		t.Fatalf("beginning account %s: %v", second.AccountID, err)
	}
	other, err := svc.Register(t.Context(), second)
	if err != nil {
		t.Fatalf("registering the second client: %v", err)
	}

	got, err := svc.AllowedOrigins(t.Context())
	if err != nil {
		t.Fatalf("AllowedOrigins: %v", err)
	}
	want := []string{"https://a.example.com", "https://b.example.com", "https://shared.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("allowed origins = %q, want %q", got, want)
	}

	if _, err := NewStore(f.pool).RevokeClient(t.Context(), f.q(), other.Client.ID, f.account, f.owner, time.Now(), ""); err != nil {
		t.Fatalf("revoking the second client: %v", err)
	}
	got, err = svc.AllowedOrigins(t.Context())
	if err != nil {
		t.Fatalf("AllowedOrigins after revocation: %v", err)
	}
	want = []string{"https://a.example.com", "https://shared.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("a revoked client's origin survived: got %q, want %q", got, want)
	}
}

func TestActiveOriginsIsEmptyWhenNoClientRegisteredOne(t *testing.T) {
	t.Parallel()

	f, svc := publicClientFixture(t)
	in := publicRegisterInput(f)
	if err := dbtest.BeginAccount(t.Context(), f.pool, in.AccountID.String()); err != nil {
		t.Fatalf("beginning account %s: %v", in.AccountID, err)
	}
	if _, err := svc.Register(t.Context(), in); err != nil {
		t.Fatalf("registering a confidential client: %v", err)
	}

	got, err := svc.AllowedOrigins(t.Context())
	if err != nil {
		t.Fatalf("AllowedOrigins: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("AllowedOrigins = %q, want none", got)
	}
}
