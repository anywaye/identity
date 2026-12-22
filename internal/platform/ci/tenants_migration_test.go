//go:build ci_invariant

package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/applications"
)

const tenantsMigration = "00046_tenants.sql"

func TestTheTenantFoundationMigrationHasTheDeclaredShape(t *testing.T) {
	body, err := os.ReadFile(filepath.Join(repoRoot(t), "migrations", tenantsMigration))
	if err != nil {
		t.Fatalf("reading migrations/%s: %v", tenantsMigration, err)
	}
	sql := string(body)
	up, down, ok := strings.Cut(sql, "-- +goose Down")
	if !ok {
		t.Fatalf("migrations/%s has no -- +goose Down section", tenantsMigration)
	}
	if !strings.Contains(up, "-- +goose Up") {
		t.Errorf("migrations/%s has no -- +goose Up marker", tenantsMigration)
	}

	// The header states the deliberate break with the old global uniqueness.
	for _, phrase := range []string{
		"00002_users.sql",
		"00008_connected_accounts.sql",
		"00016_account_isolation.sql",
		"equal tenant",
	} {
		if !strings.Contains(sql, phrase) {
			t.Errorf("migrations/%s header does not explain the change from global uniqueness (%q)", tenantsMigration, phrase)
		}
	}

	// tenants is the isolation boundary, with the same key shape as applications.
	for _, clause := range []string{
		"CREATE TABLE tenants",
		"id         uuid        PRIMARY KEY",
		"CHECK (key ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND char_length(key) BETWEEN 1 AND 63)",
		"CREATE UNIQUE INDEX tenants_key_key ON tenants (key)",
		"char_length(name) BETWEEN 1 AND 120",
		"created_at      timestamptz NOT NULL DEFAULT now()",
		"created_by      uuid        REFERENCES users (id) ON DELETE RESTRICT",
		"'anywaye', 'Anywaye'",
	} {
		if !strings.Contains(up, clause) {
			t.Errorf("migrations/%s Up is missing %q", tenantsMigration, clause)
		}
	}

	const defaultID = "00000000-0000-4000-8000-000000000001"
	if applications.DefaultTenantID != defaultID {
		t.Errorf("applications.DefaultTenantID = %q, want the seeded default tenant %q",
			applications.DefaultTenantID, defaultID)
	}
	if !strings.Contains(up, defaultID) {
		t.Errorf("migrations/%s does not seed the default tenant with %s", tenantsMigration, defaultID)
	}

	// Every existing row on all five tables is backfilled before the column is
	// made NOT NULL, inside one StatementBegin/End transaction.
	if !strings.Contains(up, "-- +goose StatementBegin") || !strings.Contains(up, "-- +goose StatementEnd") {
		t.Errorf("migrations/%s does not group the add/backfill/NOT NULL sequence in a StatementBegin/End transaction", tenantsMigration)
	}
	for _, table := range []string{"applications", "users", "sessions", "connected_accounts", "recovery_tokens"} {
		if !strings.Contains(up, "ALTER TABLE "+table+"\n    ADD COLUMN tenant_id") &&
			!strings.Contains(up, "ALTER TABLE "+table+" ADD COLUMN tenant_id") {
			t.Errorf("migrations/%s does not add tenant_id to %s", tenantsMigration, table)
		}
		backfill := "UPDATE " + table + "\n    SET tenant_id = '" + defaultID + "'"
		if !strings.Contains(up, backfill) {
			t.Errorf("migrations/%s does not backfill %s to the default tenant", tenantsMigration, table)
		}
		if !strings.Contains(up, "ALTER TABLE "+table+" ALTER COLUMN tenant_id SET NOT NULL") {
			t.Errorf("migrations/%s does not make %s.tenant_id NOT NULL", tenantsMigration, table)
		}
		index := strings.Index(up, backfill)
		notNull := strings.Index(up, "ALTER TABLE "+table+" ALTER COLUMN tenant_id SET NOT NULL")
		if index < 0 || notNull < 0 {
			continue
		}
		if notNull < index {
			t.Errorf("migrations/%s sets %s.tenant_id NOT NULL before backfilling it", tenantsMigration, table)
		}
		if !strings.Contains(up, "CREATE INDEX "+table+"_tenant_id_idx ON "+table+" (tenant_id)") {
			t.Errorf("migrations/%s does not index %s.tenant_id", tenantsMigration, table)
		}
	}

	for _, clause := range []string{
		"DROP INDEX IF EXISTS users_email_key;",
		"CREATE UNIQUE INDEX users_tenant_email_key ON users (tenant_id, email);",
		"DROP INDEX IF EXISTS connected_accounts_provider_uid_key;",
		"CREATE UNIQUE INDEX connected_accounts_tenant_provider_uid_key ON connected_accounts (tenant_id, provider, provider_uid);",
		"allowed_redirect_bases text[] NOT NULL DEFAULT '{}'",
		"'kawibot', 'Kawibot', 'web', 'kawibot.com', ARRAY['https://kawibot.com', 'https://www.kawibot.com']",
		"SET allowed_redirect_bases = ARRAY['https://anywaye.com', 'https://www.anywaye.com'] WHERE key = 'anywaye'",
	} {
		if !strings.Contains(up, clause) {
			t.Errorf("migrations/%s Up is missing %q", tenantsMigration, clause)
		}
	}

	for _, clause := range []string{
		"DELETE FROM applications WHERE key = 'kawibot';",
		"DROP COLUMN allowed_redirect_bases;",
		"CREATE UNIQUE INDEX users_email_key ON users (email);",
		"CREATE UNIQUE INDEX connected_accounts_provider_uid_key ON connected_accounts (provider, provider_uid);",
		"DROP TABLE tenants;",
	} {
		if !strings.Contains(down, clause) {
			t.Errorf("migrations/%s Down is missing %q", tenantsMigration, clause)
		}
	}
	for _, table := range []string{"applications", "users", "sessions", "connected_accounts", "recovery_tokens"} {
		if !strings.Contains(down, "ALTER TABLE "+table+" DROP COLUMN tenant_id;") {
			t.Errorf("migrations/%s Down does not drop %s.tenant_id", tenantsMigration, table)
		}
	}
}

const tenantDefaultsMigration = "00047_drop_tenant_defaults.sql"

func TestTheTenantDefaultsAreDroppedSoNoInsertFallsIntoTheDefaultTenant(t *testing.T) {
	body, err := os.ReadFile(filepath.Join(repoRoot(t), "migrations", tenantDefaultsMigration))
	if err != nil {
		t.Fatalf("reading migrations/%s: %v", tenantDefaultsMigration, err)
	}
	sql := string(body)
	up, down, ok := strings.Cut(sql, "-- +goose Down")
	if !ok {
		t.Fatalf("migrations/%s has no -- +goose Down section", tenantDefaultsMigration)
	}
	if !strings.Contains(up, "-- +goose Up") {
		t.Errorf("migrations/%s has no -- +goose Up marker", tenantDefaultsMigration)
	}

	for _, table := range []string{"applications", "users", "sessions", "connected_accounts", "recovery_tokens"} {
		drop := "ALTER TABLE " + table + " ALTER COLUMN tenant_id DROP DEFAULT;"
		if !strings.Contains(up, drop) {
			t.Errorf("migrations/%s Up is missing %q. With the default in place an insert "+
				"that forgets the tenant silently lands in anywaye.", tenantDefaultsMigration, drop)
		}
		restore := "ALTER TABLE " + table + " ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-4000-8000-000000000001';"
		if !strings.Contains(down, restore) {
			t.Errorf("migrations/%s Down is missing %q", tenantDefaultsMigration, restore)
		}
	}
}
