package tenancy

import (
	"os"
	"testing"

	"github.com/anywaye/identity/internal/platform/dbtest"
)

// The package fixture's TestMain owns the cloned database's lifetime: it is
// created once by the first Package call and dropped when the binary exits.
func TestMain(m *testing.M) {
	os.Exit(dbtest.Main(m))
}

func TestAPackageFixtureIsClonedOnceAndCarriesTheBoundary(t *testing.T) {
	app, owner := dbtest.Package(t)
	if app == nil || owner == nil {
		t.Fatal("Package returned a nil pool")
	}

	appAgain, ownerAgain := dbtest.Package(t)
	if appAgain != app || ownerAgain != owner {
		t.Error("Package cloned a second database; the fixture must be once per test binary")
	}

	ctx := t.Context()
	var who string
	if err := app.QueryRow(ctx, `select current_user`).Scan(&who); err != nil {
		t.Fatalf("reading current_user: %v", err)
	}
	if who != "identity_app" {
		t.Errorf("app pool is %q, want identity_app", who)
	}
	var ownerWho string
	if err := owner.QueryRow(ctx, `select current_user`).Scan(&ownerWho); err != nil {
		t.Fatalf("reading owner current_user: %v", err)
	}
	if ownerWho != "identity" {
		t.Errorf("owner pool is %q, want identity", ownerWho)
	}

	for _, table := range []string{"oidc_clients", "account_users", "api_keys", "account_audit_log"} {
		var policies int
		if err := app.QueryRow(ctx, `select count(*) from pg_policies where schemaname='public' and tablename=$1`, table).Scan(&policies); err != nil {
			t.Fatalf("%s: counting policies: %v", table, err)
		}
		if policies == 0 {
			t.Errorf("%s has no policies in the package clone", table)
		}
	}
}
