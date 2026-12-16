package dbtest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anywaye/identity/internal/platform/db"
)

// PackageFixture is the once-per-test-binary database every test in one
// package shares. It is cloned from the migrated identity_template with ONE
// CREATE DATABASE statement, so the 63 DDL statements, two GRANTs and DROP
// SCHEMA CASCADE that SchemaWithOwner used to run for every test are gone from
// the fixture path.
//
// The clone is a DATABASE, not a LIKE-cloned schema: policies, FORCE RLS,
// triggers, functions, enum types, constraints, indexes and the app role's
// grants all come with it. internal/tenancy/template_clone_test.go is the
// regression proof, including the negative control for the old LIKE shape.
type PackageFixture struct {
	Name  string
	App   *pgxpool.Pool
	Owner *pgxpool.Pool
}

var (
	packageOnce    sync.Once
	packageFixture *PackageFixture
	packageErr     error
)

const (
	templateSuffix = "_template"
	packageMarker  = "_pkg_"
	cloneTimeout   = 60 * time.Second
)

// Main is the TestMain wrapper that closes the package pools and drops the
// cloned database when the binary exits. A package that calls Package must
// call Main from its TestMain; a package that does not clone a database pays
// nothing — m.Run() is all that happens.
//
// The drop is bounded and logged, not fatal: a failed cleanup leaves debris
// with a name bin/provision-testdb's stale sweep removes at the next gate.
func Main(m *testing.M) int {
	code := m.Run()
	if packageFixture != nil {
		packageFixture.App.Close()
		packageFixture.Owner.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		admin, err := pgxpool.New(ctx, dsnForAdmin())
		if err == nil {
			if _, err := admin.Exec(ctx, `DROP DATABASE IF EXISTS `+packageFixture.Name); err != nil {
				fmt.Fprintf(os.Stderr, "dbtest: dropping %s: %v\n", packageFixture.Name, err)
			}
			admin.Close()
		}
	}
	return code
}

// Package returns the app-role and owner pools on this test binary's cloned
// database. Both pools are bounded: with -p 4 the four DB packages in flight
// open at most four app pools and four owner pools, well inside kit's 50
// connections-per-role ceiling. The app pool is the one under test; the owner
// pool is for setup that needs DDL, never for an assertion.
func Package(t *testing.T) (app, owner *pgxpool.Pool) {
	t.Helper()

	f := fixture(t)
	return f.App, f.Owner
}

func fixture(t *testing.T) *PackageFixture {
	t.Helper()

	if dsnForAdmin() == "" {
		t.Skipf("%s is not set, so there is no cluster to clone a package database from", EnvVar)
	}
	caller := callerPackage()
	packageOnce.Do(func() { packageFixture, packageErr = clonePackage(caller) })
	if packageErr != nil {
		t.Fatalf("cloning the per-package database for %s: %v", caller, packageErr)
	}
	return packageFixture
}

func callerPackage() string {
	pcs := make([]uintptr, 16)
	n := runtime.Callers(2, pcs)
	var testFile string
	for _, pc := range pcs[:n] {
		frame, _ := runtime.CallersFrames([]uintptr{pc}).Next()
		file := frame.File
		if file == "" || strings.Contains(file, "/internal/platform/dbtest/") {
			continue
		}
		if strings.HasSuffix(file, "_test.go") {
			testFile = file
			break
		}
	}
	if testFile == "" {
		return "unknown"
	}
	return cleanPackage(path.Base(path.Dir(testFile)))
}

func cleanPackage(name string) string {
	var clean strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			clean.WriteRune(r)
		}
	}
	if clean.Len() == 0 {
		return "unknown"
	}
	return clean.String()
}

func clonePackage(pkg string) (*PackageFixture, error) {
	base := dsnForAdmin()
	owner := ownerFromDSN(base)

	name := owner + packageMarker + pkg + "_" + strconv.Itoa(os.Getpid())
	if !safeIdentifier(name) {
		return nil, fmt.Errorf("derived database name %q is not a safe SQL identifier", name)
	}

	ctx, cancel := context.WithTimeout(context.Background(), cloneTimeout)
	defer cancel()

	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		return nil, fmt.Errorf("opening the owner connection: %w", err)
	}
	defer admin.Close()

	if _, err := admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name); err != nil {
		return nil, fmt.Errorf("clearing a stale clone: %w", err)
	}
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name+` TEMPLATE `+owner+templateSuffix+
		` OWNER `+owner); err != nil {
		return nil, fmt.Errorf("cloning %s%s: %w", owner, templateSuffix, err)
	}

	appDSN, err := withDatabase(base, name, appRoleSuffix)
	if err != nil {
		return nil, err
	}
	ownerDSN, err := withDatabase(base, name, "")
	if err != nil {
		return nil, err
	}

	opts := db.Options{MaxConns: 4, MinConns: 0, MaxConnIdleTime: time.Minute, MaxConnLifetime: time.Hour, ConnectTimeout: 10 * time.Second}
	app, err := db.Open(ctx, appDSN, opts)
	if err != nil {
		return nil, fmt.Errorf("opening the app pool on the clone: %w", err)
	}
	ownerPool, err := db.Open(ctx, ownerDSN, opts)
	if err != nil {
		app.Close()
		return nil, fmt.Errorf("opening the owner pool on the clone: %w", err)
	}

	var who string
	if err := app.QueryRow(ctx, `select current_user`).Scan(&who); err != nil {
		app.Close()
		ownerPool.Close()
		return nil, fmt.Errorf("reading current_user from the app pool: %w", err)
	}
	if !strings.HasSuffix(who, appRoleSuffix) {
		app.Close()
		ownerPool.Close()
		return nil, fmt.Errorf("the app pool is logged in as %q, which bypasses RLS", who)
	}

	return &PackageFixture{Name: name, App: app, Owner: ownerPool}, nil
}

func dsnForAdmin() string {
	value := os.Getenv(EnvVar)
	if value == "" {
		return ""
	}
	return value
}

func ownerFromDSN(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	return parsed.User.Username()
}

func withDatabase(value, dbname, roleSuffix string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("parsing %s: %w", EnvVar, err)
	}
	if roleSuffix != "" {
		password, _ := parsed.User.Password()
		parsed.User = url.UserPassword(parsed.User.Username()+roleSuffix, password)
	}
	parsed.Path = "/" + dbname
	return parsed.String(), nil
}

func withRole(value, roleSuffix string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("parsing %s: %w", EnvVar, err)
	}
	password, _ := parsed.User.Password()
	parsed.User = url.UserPassword(parsed.User.Username()+roleSuffix, password)
	return parsed.String(), nil
}

func safeIdentifier(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for i, r := range name {
		letter := (r >= 'a' && r <= 'z')
		if i == 0 {
			return letter
		}
		if !letter && !(r >= '0' && r <= '9') && r != '_' {
			return false
		}
	}
	return true
}
