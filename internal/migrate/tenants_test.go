package migrate

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/anywaye/identity/internal/applications"
	"github.com/anywaye/identity/migrations"
)

// TestTheTenantBackfillAndPerTenantUniqueness runs against a freshly migrated
// scratch database. It is in the DB tier (gate.yml), so bin/prime --fast does
// not run it; without TEST_DATABASE_URL it is skipped by newScratchDatabase and
// reported as missing by TestTheDatabaseTierActuallyRan.
func TestTheTenantBackfillAndPerTenantUniqueness(t *testing.T) {
	dsn := newScratchDatabase(t)
	ctx := context.Background()

	applied, err := Run(ctx, dsn, migrations.FS, testLogger(t))
	if err != nil {
		t.Fatalf("applying the embedded migrations to the scratch database: %v", err)
	}
	if len(applied) == 0 {
		t.Fatal("the migration run applied nothing, so the schema assertions below would prove nothing")
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("opening the scratch database: %v", err)
	}
	defer func() { _ = db.Close() }()

	var tenantID, tenantKey string
	if err := db.QueryRowContext(ctx,
		`select id::text, key from tenants where key = 'anywaye'`).Scan(&tenantID, &tenantKey); err != nil {
		t.Fatalf("the default tenant 'anywaye' was not seeded: %v", err)
	}
	if tenantID != applications.DefaultTenantID {
		t.Errorf("default tenant id = %s, want %s", tenantID, applications.DefaultTenantID)
	}

	for _, table := range []string{"applications", "users", "sessions", "connected_accounts", "recovery_tokens"} {
		var nullable string
		if err := db.QueryRowContext(ctx,
			`select is_nullable from information_schema.columns
			  where table_schema = 'public' and table_name = $1 and column_name = 'tenant_id'`, table,
		).Scan(&nullable); err != nil {
			t.Fatalf("%s has no tenant_id column: %v", table, err)
		}
		if nullable != "NO" {
			t.Errorf("%s.tenant_id is nullable, want NOT NULL", table)
		}
	}

	// 00047 removes the transitional DEFAULT: an insert that omits tenant_id
	// must be refused, not silently assigned to the default tenant.
	for _, table := range []string{"applications", "users", "sessions", "connected_accounts", "recovery_tokens"} {
		var columnDefault *string
		if err := db.QueryRowContext(ctx,
			`select column_default from information_schema.columns
			  where table_schema = 'public' and table_name = $1 and column_name = 'tenant_id'`, table,
		).Scan(&columnDefault); err != nil {
			t.Fatalf("reading %s.tenant_id default: %v", table, err)
		}
		if columnDefault != nil {
			t.Errorf("%s.tenant_id still has DEFAULT %q, want no default", table, *columnDefault)
		}
	}

	var appCount int
	if err := db.QueryRowContext(ctx, `select count(*) from applications where tenant_id = $1`, tenantID).Scan(&appCount); err != nil {
		t.Fatalf("counting applications in the default tenant: %v", err)
	}
	if appCount != 4 {
		t.Errorf("applications in the default tenant = %d, want 4 (anywaye, boat, boax, kawibot)", appCount)
	}

	var bases string
	if err := db.QueryRowContext(ctx,
		`select allowed_redirect_bases::text from applications where key = 'anywaye'`).Scan(&bases); err != nil {
		t.Fatalf("reading anywaye's allowed_redirect_bases: %v", err)
	}
	if want := "{https://anywaye.com,https://www.anywaye.com}"; bases != want {
		t.Errorf("anywaye bases = %q, want %q", bases, want)
	}

	const otherTenant = "00000000-0000-4000-8000-000000000002"
	if _, err := db.ExecContext(ctx,
		`insert into tenants (id, key, name) values ($1, 'kawibot', 'Kawibot')`, otherTenant); err != nil {
		t.Fatalf("creating a second equal tenant: %v", err)
	}
	var kawibotBases string
	if err := db.QueryRowContext(ctx,
		`select allowed_redirect_bases::text from applications where key = 'kawibot'`).Scan(&kawibotBases); err != nil {
		t.Fatalf("reading kawibot's allowed_redirect_bases: %v", err)
	}
	if want := "{https://kawibot.com,https://www.kawibot.com}"; kawibotBases != want {
		t.Errorf("kawibot bases = %q, want %q", kawibotBases, want)
	}

	// One email address may exist once per tenant, and once only per tenant.
	if _, err := db.ExecContext(ctx,
		`insert into users (tenant_id, email, password_digest) values ($1, 'shared@example.com', 'digest')`, tenantID); err != nil {
		t.Fatalf("inserting the first tenant's user: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`insert into users (tenant_id, email, password_digest) values ($1, 'shared@example.com', 'digest')`, otherTenant); err != nil {
		t.Errorf("the same email in a second tenant was refused: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`insert into users (tenant_id, email, password_digest) values ($1, 'shared@example.com', 'digest')`, tenantID); !isUniqueViolation(err) {
		t.Errorf("a duplicate email in one tenant returned %v, want a unique violation", err)
	}

	// Likewise a provider identity: shared across tenants, unique within one.
	var userID string
	if err := db.QueryRowContext(ctx,
		`select id::text from users where tenant_id = $1 and email = 'shared@example.com'`, tenantID).Scan(&userID); err != nil {
		t.Fatalf("reading the first tenant's user: %v", err)
	}
	for _, tenant := range []string{tenantID, otherTenant} {
		if _, err := db.ExecContext(ctx,
			`insert into connected_accounts (tenant_id, user_id, provider, provider_uid, access_token_ciphertext)
			 values ($1, $2, 'google', 'shared-provider-uid', 'cipher')`, tenant, userID); err != nil {
			t.Fatalf("inserting connected account for tenant %s: %v", tenant, err)
		}
	}
	if _, err := db.ExecContext(ctx,
		`insert into connected_accounts (tenant_id, user_id, provider, provider_uid, access_token_ciphertext)
		 values ($1, $2, 'google', 'shared-provider-uid', 'cipher')`, tenantID, userID); !isUniqueViolation(err) {
		t.Errorf("a duplicate provider identity in one tenant returned %v, want a unique violation", err)
	}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
