package oauth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/platform/dbtest"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
	"github.com/anywaye/identity/internal/users"
)

func newAccountUser(t *testing.T, pool dbtest.DBPool) id.UUID {
	t.Helper()

	u, err := users.NewStore(pool).Create(context.Background(), pool, users.CreateParams{TenantID: tenants.DefaultTenantID(), Email: dbtest.UniqueEmail(t),
		PasswordDigest: "$argon2id$fake",
	})
	if err != nil {
		t.Fatalf("creating the user to link to: %v", err)
	}
	return u.ID
}

func TestStoreCreateAndReadBack(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	userID := newAccountUser(t, pool)
	expiresAt := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)

	created, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID:                 userID,
		Provider:               ProviderGoogle,
		ProviderUID:            "107346492749283471920",
		AccessTokenCiphertext:  "v1.abcdef",
		RefreshTokenCiphertext: "v1.abcdef",
		ExpiresAt:              &expiresAt,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if created.ID.IsZero() {
		t.Error("Create returned a zero id")
	}
	if created.UserID != userID {
		t.Errorf("UserID = %s, want %s", created.UserID, userID)
	}
	if created.Provider != ProviderGoogle {
		t.Errorf("Provider = %q, want %q", created.Provider, ProviderGoogle)
	}
	if created.ProviderUID != "107346492749283471920" {
		t.Errorf("ProviderUID = %q, want it stored verbatim", created.ProviderUID)
	}
	if created.ExpiresAt == nil || !created.ExpiresAt.Equal(expiresAt) {
		t.Errorf("ExpiresAt = %v, want %s", created.ExpiresAt, expiresAt)
	}
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Errorf("timestamps not set: created_at=%v updated_at=%v", created.CreatedAt, created.UpdatedAt)
	}

	found, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGoogle, "107346492749283471920")
	if err != nil {
		t.Fatalf("ByProviderUID: %v", err)
	}
	if found.ID != created.ID {
		t.Errorf("ByProviderUID returned id %s, want %s", found.ID, created.ID)
	}
}

func TestStoreCreateStoresNullForAMissingRefreshToken(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	userID := newAccountUser(t, pool)

	created, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID:                userID,
		Provider:              ProviderGitHub,
		ProviderUID:           "583231",
		AccessTokenCiphertext: "v1.abcdef",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.RefreshTokenCiphertext != "" {
		t.Errorf("RefreshTokenCiphertext = %q, want empty for SQL NULL", created.RefreshTokenCiphertext)
	}

	round, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGitHub, "583231")
	if err != nil {
		t.Fatalf("ByProviderUID: %v", err)
	}
	if round.RefreshTokenCiphertext != "" {
		t.Errorf("the read-back row has RefreshTokenCiphertext = %q, want empty", round.RefreshTokenCiphertext)
	}
	if round.ExpiresAt != nil {
		t.Errorf("ExpiresAt = %v, want nil when the provider issues no expiry", *round.ExpiresAt)
	}
}

func TestStoreCreateRejectsTheSameProviderIdentityTwice(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	first := newAccountUser(t, pool)
	second := newAccountUser(t, pool)

	params := NewAccount{TenantID: DefaultTenant(),
		UserID:                first,
		Provider:              ProviderGoogle,
		ProviderUID:           "the-same-person",
		AccessTokenCiphertext: "v1.abcdef",
	}
	if _, err := store.Create(ctx, pool, params); err != nil {
		t.Fatalf("first Create: %v", err)
	}

	params.UserID = second
	_, err := store.Create(ctx, pool, params)
	if !errors.Is(err, ErrAlreadyLinked) {
		t.Fatalf("second Create = %v, want errors.Is(_, ErrAlreadyLinked)", err)
	}

	owner, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGoogle, "the-same-person")
	if err != nil {
		t.Fatalf("ByProviderUID: %v", err)
	}
	if owner.UserID != first {
		t.Errorf("the account is owned by %s, want %s", owner.UserID, first)
	}
}

func TestStoreTheSameUIDOnTwoProvidersIsTwoAccounts(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	userID := newAccountUser(t, pool)

	for _, provider := range []string{ProviderGoogle, ProviderGitHub} {
		if _, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
			UserID:                userID,
			Provider:              provider,
			ProviderUID:           "583231",
			AccessTokenCiphertext: "v1.abcdef",
		}); err != nil {
			t.Errorf("Create for %s: %v", provider, err)
		}
	}
}

func TestStoreCreateRefusesAProviderOutsideTheEnum(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	_, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID:                newAccountUser(t, pool),
		Provider:              "netflix",
		ProviderUID:           "001234",
		AccessTokenCiphertext: "v1.abcdef",
	})
	if err == nil {
		t.Fatal("Create accepted a provider outside the oauth_provider enum")
	}
	if errors.Is(err, ErrAlreadyLinked) {
		t.Errorf("an out-of-enum provider reported as ErrAlreadyLinked: %v", err)
	}
}

func TestStoreLookupsMissCleanly(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	if _, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGoogle, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ByProviderUID on a missing row = %v, want errors.Is(_, ErrNotFound)", err)
	}
}

func TestStoreRefreshTokens(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	userID := newAccountUser(t, pool)
	created, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID:                userID,
		Provider:              ProviderGoogle,
		ProviderUID:           "107346492749283471920",
		AccessTokenCiphertext: "v1.first-access",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	expiresAt := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	if err := store.RefreshTokens(ctx, pool, DefaultTenant(), created.ID, StoredTokens{
		AccessTokenCiphertext:  "v1.second-access",
		RefreshTokenCiphertext: "v1.first-refresh",
		ExpiresAt:              &expiresAt,
	}); err != nil {
		t.Fatalf("RefreshTokens: %v", err)
	}

	got, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGoogle, "107346492749283471920")
	if err != nil {
		t.Fatalf("ByProviderUID: %v", err)
	}
	if got.AccessTokenCiphertext != "v1.second-access" {
		t.Errorf("AccessTokenCiphertext = %q, want the refreshed value", got.AccessTokenCiphertext)
	}
	if got.RefreshTokenCiphertext != "v1.first-refresh" {
		t.Errorf("RefreshTokenCiphertext = %q, want the newly issued one", got.RefreshTokenCiphertext)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expiresAt) {
		t.Errorf("ExpiresAt = %v, want %s", got.ExpiresAt, expiresAt)
	}
	if got.UserID != userID || got.ProviderUID != created.ProviderUID || got.ID != created.ID {
		t.Errorf("RefreshTokens moved the link: %+v", got)
	}
}

func TestStoreRefreshTokensKeepsAnExistingRefreshTokenWhenNoneIsIssued(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	created, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID:                 newAccountUser(t, pool),
		Provider:               ProviderGoogle,
		ProviderUID:            "107346492749283471920",
		AccessTokenCiphertext:  "v1.first-access",
		RefreshTokenCiphertext: "v1.the-refresh",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := store.RefreshTokens(ctx, pool, DefaultTenant(), created.ID, StoredTokens{AccessTokenCiphertext: "v1.second-access"}); err != nil {
		t.Fatalf("RefreshTokens: %v", err)
	}

	got, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGoogle, "107346492749283471920")
	if err != nil {
		t.Fatalf("ByProviderUID: %v", err)
	}
	if got.RefreshTokenCiphertext != "v1.the-refresh" {
		t.Errorf("RefreshTokenCiphertext = %q, want the stored one kept", got.RefreshTokenCiphertext)
	}
}

func TestStoreRefreshTokensMissesCleanly(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)

	err := store.RefreshTokens(context.Background(), pool, DefaultTenant(), id.MustNew(), StoredTokens{
		AccessTokenCiphertext: "v1.abcdef",
	})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("RefreshTokens on a missing row = %v, want errors.Is(_, ErrNotFound)", err)
	}
}

func TestStoreDeleteUserCascades(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	userID := newAccountUser(t, pool)
	if _, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID:                userID,
		Provider:              ProviderGoogle,
		ProviderUID:           "107346492749283471920",
		AccessTokenCiphertext: "v1.abcdef",
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		t.Fatalf("deleting the user: %v", err)
	}

	if _, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGoogle, "107346492749283471920"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the connected account survived the user: %v", err)
	}
}

func TestConnectedAccountsHasExactlyOneApplicationUniqueIndex(t *testing.T) {
	pool := dbtest.Schema(t)

	rows, err := pool.Query(context.Background(), `
		SELECT ARRAY(
			SELECT a.attname
			FROM generate_subscripts(i.indkey, 1) AS s
			JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[s]
			ORDER BY s
		)
		FROM pg_index i
		WHERE i.indrelid = 'connected_accounts'::regclass AND i.indisunique AND NOT i.indisprimary`)
	if err != nil {
		t.Fatalf("listing unique indexes on connected_accounts: %v", err)
	}
	defer rows.Close()

	var indexes [][]string
	for rows.Next() {
		var columns []string
		if err := rows.Scan(&columns); err != nil {
			t.Fatalf("scanning an index column list: %v", err)
		}
		indexes = append(indexes, columns)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("reading the index list: %v", err)
	}

	if len(indexes) != 1 || !slices.Equal(indexes[0], []string{"tenant_id", "provider", "provider_uid"}) {
		t.Errorf("connected_accounts has application-level unique indexes on %v, want exactly one on "+
			"(tenant_id, provider, provider_uid). The duplicate detection matches on SQLSTATE 23505 alone "+
			"and can no longer tell a re-linked provider identity in one tenant from a collision with "+
			"another tenant or a violation of a new constraint", indexes)
	}
}

func TestStoreCreateEnforcesTheProviderUIDLength(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	userID := newAccountUser(t, pool)

	for _, uid := range []string{"", strings.Repeat("x", 256)} {
		_, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
			UserID:                userID,
			Provider:              ProviderGoogle,
			ProviderUID:           uid,
			AccessTokenCiphertext: "v1.abcdef",
		})
		if err == nil {
			t.Errorf("Create accepted a %d-character provider_uid", len(uid))
		}
	}
}

func TestStoreListForUserReturnsOnlyThatUsersLinks(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	first := newAccountUser(t, pool)
	second := newAccountUser(t, pool)
	third := newAccountUser(t, pool)

	mine, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID: first, Provider: ProviderGoogle, ProviderUID: "mine-google",
		AccessTokenCiphertext: "v1.abcdef",
	})
	if err != nil {
		t.Fatalf("Create the first link: %v", err)
	}
	if _, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID: first, Provider: ProviderGitHub, ProviderUID: "mine-github",
		AccessTokenCiphertext: "v1.abcdef",
	}); err != nil {
		t.Fatalf("Create the second link: %v", err)
	}
	if _, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID: second, Provider: ProviderGoogle, ProviderUID: "theirs-google",
		AccessTokenCiphertext: "v1.abcdef",
	}); err != nil {
		t.Fatalf("Create somebody else's link: %v", err)
	}

	got, err := store.ListForUser(ctx, DefaultTenant(), first)
	if err != nil {
		t.Fatalf("ListForUser: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ListForUser returned %d rows, want 2 of mine", len(got))
	}
	for _, row := range got {
		if row.UserID != first {
			t.Errorf("ListForUser returned a row owned by %s, want only %s", row.UserID, first)
		}
		if row.ID.IsZero() || row.Provider == "" || row.CreatedAt.IsZero() {
			t.Errorf("ListForUser returned an incomplete projection: %+v", row)
		}
		if row.ID == mine.ID && row.Provider != ProviderGoogle {
			t.Errorf("ListForUser mislabelled the google link: %+v", row)
		}
	}

	empty, err := store.ListForUser(ctx, DefaultTenant(), third)
	if err != nil {
		t.Fatalf("ListForUser for a user with no links: %v", err)
	}
	if empty == nil {
		t.Error("ListForUser returned nil for a user with no links, want a non-nil empty slice so a " +
			"handler can render [] rather than null")
	}
	if len(empty) != 0 {
		t.Errorf("ListForUser returned %d rows for a user with no links", len(empty))
	}
}

func TestStoreDeleteForUserIsScopedByIdAndOwnerInOneStatement(t *testing.T) {
	pool := dbtest.Schema(t)
	store := NewStore(pool)
	ctx := context.Background()

	owner := newAccountUser(t, pool)
	stranger := newAccountUser(t, pool)

	mine, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID: owner, Provider: ProviderGoogle, ProviderUID: "mine-google",
		AccessTokenCiphertext: "v1.abcdef",
	})
	if err != nil {
		t.Fatalf("Create the owner's link: %v", err)
	}
	theirs, err := store.Create(ctx, pool, NewAccount{TenantID: DefaultTenant(),
		UserID: stranger, Provider: ProviderGitHub, ProviderUID: "theirs-github",
		AccessTokenCiphertext: "v1.abcdef",
	})
	if err != nil {
		t.Fatalf("Create the stranger's link: %v", err)
	}

	for _, tc := range []struct {
		name    string
		id      id.UUID
		userID  id.UUID
		wantErr error
	}{
		{"the wrong owner", mine.ID, stranger, ErrNotFound},
		{"somebody else's row by this owner", theirs.ID, owner, ErrNotFound},
		{"an id nobody owns", id.MustNew(), owner, ErrNotFound},
	} {
		if err := store.DeleteForUser(ctx, DefaultTenant(), tc.id, tc.userID); !errors.Is(err, tc.wantErr) {
			t.Errorf("DeleteForUser (%s) = %v, want errors.Is(_, %v)", tc.name, err, tc.wantErr)
		}
	}

	for _, probe := range []struct {
		label    string
		provider string
		uid      string
		wantErr  error
	}{
		{"the owner's row survived the wrong-owner attempts", ProviderGoogle, "mine-google", nil},
		{"the stranger's row survived the wrong-owner attempt", ProviderGitHub, "theirs-github", nil},
	} {
		_, err := store.ByProviderUID(ctx, pool, DefaultTenant(), probe.provider, probe.uid)
		if probe.wantErr == nil && err != nil {
			t.Errorf("%s: ByProviderUID = %v, want the row still present", probe.label, err)
		}
	}

	if err := store.DeleteForUser(ctx, DefaultTenant(), mine.ID, owner); err != nil {
		t.Fatalf("DeleteForUser with both keys correct: %v", err)
	}
	if _, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGoogle, "mine-google"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the owner's row survived a correctly scoped delete: %v", err)
	}
	if _, err := store.ByProviderUID(ctx, pool, DefaultTenant(), ProviderGitHub, "theirs-github"); err != nil {
		t.Errorf("deleting the owner's row also deleted the stranger's: %v", err)
	}
}

func DefaultTenant() id.UUID { return tenants.DefaultTenantID() }
