package tenants

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/anywaye/identity/internal/applications"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/id"
)

type fakeQuerier struct {
	sql  string
	args []any
	row  pgx.Row
}

func (f *fakeQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unexpected Exec")
}

func (f *fakeQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected Query")
}

func (f *fakeQuerier) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	f.sql = sql
	f.args = args
	return f.row
}

type fakeRow struct {
	values []any
	err    error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.values) {
		return errors.New("scan destination count mismatch")
	}
	for i, d := range dest {
		switch target := d.(type) {
		case *id.UUID:
			*target = r.values[i].(id.UUID)
		case *string:
			*target = r.values[i].(string)
		case *time.Time:
			*target = r.values[i].(time.Time)
		case *[]string:
			*target = r.values[i].([]string)
		default:
			return errors.New("unexpected scan destination type")
		}
	}
	return nil
}

func TestResolveByApplicationKeyReturnsBothTheTenantAndItsApplication(t *testing.T) {
	tenantID := id.MustNew()
	appID := id.MustNew()
	created := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	bases := []string{"https://kawibot.com", "https://www.kawibot.com"}

	q := &fakeQuerier{row: fakeRow{values: []any{
		tenantID, "anywaye", "Anywaye", created,
		appID, tenantID, "kawibot", "Kawibot", "web", "kawibot.com", bases, created,
	}}}

	resolver := NewResolver(nil)
	got, err := resolver.ResolveByApplicationKey(context.Background(), q, "kawibot")
	if err != nil {
		t.Fatalf("ResolveByApplicationKey: %v", err)
	}

	joined := strings.ToLower(q.sql)
	if !strings.Contains(joined, "from applications") || !strings.Contains(joined, "join tenants on tenants.id = applications.tenant_id") {
		t.Errorf("query %q does not join applications to tenants on tenant_id", q.sql)
	}
	if !strings.Contains(joined, "where applications.key = $1") || len(q.args) != 1 || q.args[0] != "kawibot" {
		t.Errorf("query %q with args %v does not filter by the application key", q.sql, q.args)
	}

	if got.Tenant.ID != tenantID || got.Tenant.Key != "anywaye" || got.Tenant.Name != "Anywaye" {
		t.Errorf("Tenant = %+v, want %s anywaye Anywaye", got.Tenant, tenantID)
	}
	app := got.Application
	if app.ID != appID || app.TenantID != tenantID || app.Key != "kawibot" ||
		app.Name != "Kawibot" || app.Kind != "web" || app.Domain != "kawibot.com" {
		t.Errorf("Application = %+v, want kawibot in tenant %s", app, tenantID)
	}
	if len(app.AllowedRedirectBases) != 2 || app.AllowedRedirectBases[0] != bases[0] || app.AllowedRedirectBases[1] != bases[1] {
		t.Errorf("AllowedRedirectBases = %q, want %q", app.AllowedRedirectBases, bases)
	}
}

func TestResolveByApplicationKeyRefusesMissingKeyAndMissingRow(t *testing.T) {
	resolver := NewResolver(nil)

	q := &fakeQuerier{}
	if _, err := resolver.ResolveByApplicationKey(context.Background(), q, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty key returned %v, want ErrNotFound", err)
	}
	if q.sql != "" {
		t.Errorf("empty key queried the database with %q", q.sql)
	}

	q = &fakeQuerier{row: fakeRow{err: pgx.ErrNoRows}}
	if _, err := resolver.ResolveByApplicationKey(context.Background(), q, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown key returned %v, want ErrNotFound", err)
	}
}

var _ db.Querier = (*fakeQuerier)(nil)

func TestDefaultTenantIDMatchesTheSeededRow(t *testing.T) {
	if got, want := DefaultTenantID().String(), applications.DefaultTenantID; got != want {
		t.Errorf("DefaultTenantID() = %q, want %q", got, want)
	}
	if got, want := DefaultResolution().Tenant.Key, DefaultKey; got != want {
		t.Errorf("DefaultResolution().Tenant.Key = %q, want %q", got, want)
	}
	if DefaultResolution().Tenant.ID != DefaultTenantID() {
		t.Errorf("DefaultResolution().Tenant.ID = %s, want %s", DefaultResolution().Tenant.ID, DefaultTenantID())
	}
}

func TestResolveByDomainJoinsApplicationsToTenants(t *testing.T) {
	tenantID := id.MustNew()
	appID := id.MustNew()
	created := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	q := &fakeQuerier{row: fakeRow{values: []any{
		tenantID, "kawibot", "Kawibot", created,
		appID, tenantID, "kawibot", "Kawibot", "web", "kawibot.com", []string{"https://kawibot.com"}, created,
	}}}
	resolver := NewResolver(nil)
	got, err := resolver.ResolveByDomain(context.Background(), q, "kawibot.com")
	if err != nil {
		t.Fatalf("ResolveByDomain: %v", err)
	}
	if !strings.Contains(strings.ToLower(q.sql), "where applications.domain = $1") || len(q.args) != 1 || q.args[0] != "kawibot.com" {
		t.Errorf("query %q with args %v does not filter by domain", q.sql, q.args)
	}
	if got.Tenant.ID != tenantID || got.Application.Key != "kawibot" || got.Application.Domain != "kawibot.com" {
		t.Errorf("ResolveByDomain = %+v, want kawibot in tenant %s", got, tenantID)
	}
}

func TestResolveRequestRefusesUnknownAndMismatchedApplications(t *testing.T) {
	resolver := NewResolver(nil)

	for name, tc := range map[string]struct {
		key     string
		domain  string
		row     pgx.Row
		wantErr error
	}{
		"unknown application": {
			key: "netflix", row: fakeRow{err: pgx.ErrNoRows}, wantErr: ErrUnknownApplication,
		},
		"empty application key": {
			key: "", row: fakeRow{err: pgx.ErrNoRows}, wantErr: nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := &fakeQuerier{row: tc.row}
			_, err := resolver.ResolveRequest(context.Background(), q, tc.key, tc.domain)
			switch {
			case tc.wantErr == nil && err != nil:
				t.Errorf("ResolveRequest = %v, want nil", err)
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Errorf("ResolveRequest = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}

	// Two different applications can't be mixed in one request: the key and
	// the domain resolve to different tenants/applications.
	tenantA, tenantB := id.MustNew(), id.MustNew()
	created := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	q := &sequenceQuerier{rows: []pgx.Row{
		fakeRow{values: []any{tenantA, "anywaye", "Anywaye", created,
			id.MustNew(), tenantA, "anywaye", "Anywaye", "web", "anywaye.com", []string{"https://anywaye.com"}, created}},
		fakeRow{values: []any{tenantB, "other", "Other", created,
			id.MustNew(), tenantB, "other", "Other", "web", "other.test", []string{"https://other.test"}, created}},
	}}
	if _, err := resolver.ResolveRequest(context.Background(), q, "anywaye", "other.test"); !errors.Is(err, ErrApplicationMismatch) {
		t.Errorf("ResolveRequest with a mismatched application and domain = %v, want ErrApplicationMismatch", err)
	}
}

type sequenceQuerier struct {
	sql  string
	args []any
	rows []pgx.Row
}

func (q *sequenceQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unexpected Exec")
}
func (q *sequenceQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected Query")
}
func (q *sequenceQuerier) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q.sql, q.args = sql, args
	row := q.rows[0]
	q.rows = q.rows[1:]
	return row
}

func TestTenantContextRoundTripAndDefault(t *testing.T) {
	if got := TenantIDFromContext(context.Background()); got != DefaultTenantID() {
		t.Errorf("TenantIDFromContext(background) = %s, want the default tenant %s", got, DefaultTenantID())
	}
	if _, ok := FromContext(context.Background()); ok {
		t.Error("FromContext(background) reported a resolution")
	}

	want := DefaultResolution()
	want.Tenant.ID = id.MustNew()
	ctx := WithResolution(context.Background(), want)
	got, ok := FromContext(ctx)
	if !ok || got.Tenant.ID != want.Tenant.ID {
		t.Fatalf("FromContext = %+v, %v; want tenant %s", got, ok, want.Tenant.ID)
	}
	if TenantIDFromContext(ctx) != want.Tenant.ID {
		t.Errorf("TenantIDFromContext = %s, want %s", TenantIDFromContext(ctx), want.Tenant.ID)
	}
}
