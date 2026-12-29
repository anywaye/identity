package oidc

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/apikeys"
	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/clock"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

// This file covers the diagnostics:read grant: a read-only, account-bound
// capability for agent-run production investigations. It exercises the real
// scope vocabulary, the real client_credentials mint path and the real outbox
// append — no fakes of the code under test. The database-backed cases need
// TEST_DATABASE_URL; without it they fail loudly rather than skip (AGENTS.md).

func TestDiagnosticsScopeIsDeclaredAndReadOnly(t *testing.T) {
	t.Parallel()

	if !IsSupportedScope(ScopeDiagnosticsRead) {
		t.Fatalf("IsSupportedScope(%q) = false; the scope is not in the closed vocabulary", ScopeDiagnosticsRead)
	}
	if !slices.Contains(SupportedScopes, ScopeDiagnosticsRead) {
		t.Fatal("the scope is supported but is not published in discovery")
	}
	// The write form is the one that must not exist. A read-only scope whose
	// write twin is one string away from it is a scope a caller can guess at.
	if IsSupportedScope("diagnostics:write") {
		t.Error("diagnostics:write is supported; a read-only scope grew a write twin")
	}
	if got := FirstUnsupported([]string{"diagnostics:write"}); got != "diagnostics:write" {
		t.Errorf("FirstUnsupported = %q, want diagnostics:write to be refused by name", got)
	}
}

func TestDiagnosticsScopeIsNotInTheOpaqueAPIKeyVocabulary(t *testing.T) {
	t.Parallel()

	// The two closed vocabularies are deliberately different. tunnels:write is
	// the precedent: a service-principal-only scope lives in oidc, not in the
	// opaque api-key set where every scope must be enforced on a /v1 route.
	for _, scope := range apikeys.AllScopes() {
		if scope == ScopeDiagnosticsRead || scope == ScopeFeedbackWrite {
			t.Fatalf("%s leaked into apikeys.AllScopes, where no route enforces it", scope)
		}
	}
}

func TestTokenReasonAndTraceIDContext(t *testing.T) {
	t.Parallel()

	ctx := WithTokenTraceID(WithTokenReason(context.Background(), "investigate the 500 spike"), "trace-diag-01")
	if got := TokenReason(ctx); got != "investigate the 500 spike" {
		t.Errorf("reason = %q", got)
	}
	if got := TokenTraceID(ctx); got != "trace-diag-01" {
		t.Errorf("trace_id = %q", got)
	}
	if got := TokenReason(context.Background()); got != "" {
		t.Errorf("an absent reason read back as %q, want empty", got)
	}
	if got := TokenTraceID(context.Background()); got != "" {
		t.Errorf("an absent trace_id read back as %q, want empty", got)
	}
}

func TestTokenMetadataRefusesUnboundedAndControlText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		reason  string
		traceID string
		ok      bool
	}{
		{name: "bounded values", reason: "investigate the 500 spike", traceID: "trace-diag-01", ok: true},
		{name: "both absent", ok: true},
		{name: "reason at the ceiling", reason: strings.Repeat("r", maxTokenReasonLength), traceID: "t1", ok: true},
		{name: "reason over the ceiling", reason: strings.Repeat("r", maxTokenReasonLength+1), traceID: "t1"},
		{name: "trace_id over the ceiling", reason: "r1", traceID: strings.Repeat("t", maxTokenTraceIDLength+1)},
		{name: "a newline in the reason", reason: "line one\nline two", traceID: "t1"},
		{name: "a newline in the trace id", reason: "r1", traceID: "t1\ninject"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateTokenMetadata(tt.reason, tt.traceID)
			if tt.ok && err != nil {
				t.Fatalf("validateTokenMetadata = %v, want nil", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("validateTokenMetadata accepted text that must be refused")
			}
		})
	}
}

func TestDiagnosticsAuditEventCarriesActorAccountReasonAndTraceID(t *testing.T) {
	t.Parallel()

	now := storeTestNow
	principalRow, account := id.MustNew(), id.MustNew()
	event, err := outbox.NewServicePrincipalTokenMinted(
		now, principalRow, account, "client-diag", ScopeDiagnosticsRead, AudienceHarness,
		"investigate the 500 spike", "trace-diag-01",
	)
	if err != nil {
		t.Fatalf("building the audit event: %v", err)
	}
	if err := event.Validate(); err != nil {
		t.Fatalf("the event does not satisfy core's schema: %v", err)
	}
	if event.Type != outbox.EventServicePrincipalTokenMinted {
		t.Errorf("type = %q", event.Type)
	}
	if event.Subject != principalRow.String() {
		t.Errorf("subject = %q, want the principal row id %q (the actor)", event.Subject, principalRow)
	}

	var payload struct {
		ClientID  string `json:"client_id"`
		AccountID string `json:"account_id"`
		ActorID   string `json:"actor_id"`
		Scope     string `json:"scope"`
		Audience  string `json:"audience"`
		Reason    string `json:"reason"`
		TraceID   string `json:"trace_id"`
	}
	if err := json.Unmarshal(event.Data, &payload); err != nil {
		t.Fatalf("the event payload does not parse: %v", err)
	}
	fields := []struct{ name, got, want string }{
		{"account_id", payload.AccountID, account.String()},
		{"actor_id", payload.ActorID, principalRow.String()},
		{"scope", payload.Scope, ScopeDiagnosticsRead},
		{"audience", payload.Audience, AudienceHarness},
		{"reason", payload.Reason, "investigate the 500 spike"},
		{"trace_id", payload.TraceID, "trace-diag-01"},
	}
	for _, field := range fields {
		if field.got != field.want {
			t.Errorf("%s = %q, want %q", field.name, field.got, field.want)
		}
	}
	if strings.Contains(string(event.Data), "secret") || strings.Contains(string(event.Data), "digest") {
		t.Error("the audit event carries a credential or a digest")
	}
}

type diagnosticsFixture struct {
	pool    db.Pool
	ctx     context.Context
	account id.UUID
	owner   id.UUID
	service *ServicePrincipalService
	storage *Storage
	events  *outbox.Store
}

func newDiagnosticsFixture(t *testing.T) diagnosticsFixture {
	t.Helper()
	pool := dbtest.Schema(t)
	ctx := t.Context()
	q := db.Direct{Pool: pool}
	clk := clock.NewFake(storeTestNow)
	store := NewStore(pool)
	events := outbox.NewStore(pool)
	service := NewServicePrincipalService(db.TxRunner{Pool: pool}, store, events, clk, q)

	key, err := LoadSigningKey(pemFor(t, 2048, pkcs8), "anywaye-test-key")
	if err != nil {
		t.Fatal(err)
	}
	storage := NewStorageWithEvents(store, nil, nil, key, clk, q, "", events)

	account, owner := id.MustNew(), id.MustNew()
	if _, err := q.Queryer().Exec(ctx,
		`INSERT INTO users (tenant_id, id, email, password_digest) VALUES ($1, $2, $3, $4)`,
		tenants.DefaultTenantID(), owner, dbtest.UniqueEmail(t), "digest"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Queryer().Exec(ctx,
		`INSERT INTO accounts (id, name, slug) VALUES ($1, $2, $3)`,
		account, "diagnostics test", "diag-"+account.String()[:8]); err != nil {
		t.Fatal(err)
	}
	if err := dbtest.BeginAccount(ctx, q.Queryer(), account.String()); err != nil {
		t.Fatalf("beginning account %s: %v", account, err)
	}
	if _, err := q.Queryer().Exec(ctx,
		`INSERT INTO account_users (account_id, user_id, role) VALUES ($1, $2, 'owner')`,
		account, owner); err != nil {
		t.Fatal(err)
	}

	return diagnosticsFixture{
		pool: pool, ctx: ctx, account: account, owner: owner,
		service: service, storage: storage, events: events,
	}
}

func (f diagnosticsFixture) principal(t *testing.T, name string, scopes, audiences []string) CreatedServicePrincipal {
	t.Helper()
	created, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: name,
		Scopes: scopes, Audiences: audiences,
	})
	if err != nil {
		t.Fatalf("Create(%s): %v", name, err)
	}
	return created
}

func (f diagnosticsFixture) ctxFor(secret, audience, reason, traceID string) context.Context {
	ctx := WithTokenDigest(WithTokenAudience(f.ctx, audience), SecretDigest(secret))
	if reason != "" {
		ctx = WithTokenReason(ctx, reason)
	}
	if traceID != "" {
		ctx = WithTokenTraceID(ctx, traceID)
	}
	return ctx
}

func TestDiagnosticsTokenMintRequiresTheScopeToBeConfigured(t *testing.T) {
	f := newDiagnosticsFixture(t)

	// The principal may reach the harness audience, but it was registered for
	// the tunnel scope only. The refusal must come from the scope check.
	limited := f.principal(t, "tunnels-only",
		[]string{ScopeTunnelsWrite}, []string{AudienceBoax, AudienceHarness})
	limitedCtx := f.ctxFor(limited.Secret, AudienceHarness, "", "")
	if _, err := f.storage.ClientCredentialsTokenRequest(limitedCtx, limited.Principal.ClientID, []string{ScopeDiagnosticsRead}); err == nil {
		t.Fatal("a principal without diagnostics:read minted a diagnostics token")
	}

	configured := f.principal(t, "diagnostics", []string{ScopeDiagnosticsRead}, []string{AudienceHarness})
	configuredCtx := f.ctxFor(configured.Secret, AudienceHarness, "", "")
	request, err := f.storage.ClientCredentialsTokenRequest(configuredCtx, configured.Principal.ClientID, []string{ScopeDiagnosticsRead})
	if err != nil {
		t.Fatalf("minting the configured scope: %v", err)
	}
	if !slices.Equal(request.GetScopes(), []string{ScopeDiagnosticsRead}) {
		t.Errorf("granted scopes = %v", request.GetScopes())
	}
}

func TestDiagnosticsTokenIsReadOnly(t *testing.T) {
	f := newDiagnosticsFixture(t)

	readOnly := f.principal(t, "read-only", []string{ScopeDiagnosticsRead}, []string{AudienceHarness})
	ctx := f.ctxFor(readOnly.Secret, AudienceHarness, "", "")
	if _, err := f.storage.ClientCredentialsTokenRequest(ctx, readOnly.Principal.ClientID, []string{ScopeTunnelsWrite}); err == nil {
		t.Fatal("a read-only principal minted the tunnel write scope")
	}
	for _, unknown := range []string{"diagnostics:write", "totally:unknown"} {
		if _, err := f.storage.ClientCredentialsTokenRequest(ctx, readOnly.Principal.ClientID, []string{unknown}); err == nil {
			t.Errorf("an unknown scope %q was accepted at the mint gate", unknown)
		}
	}

	// The read scope cannot share a credential with a write scope.
	_, err := f.service.Create(f.ctx, CreateServicePrincipalInput{
		AccountID: f.account, CreatedBy: f.owner, Name: "mixed",
		Scopes:    []string{ScopeDiagnosticsRead, ScopeTunnelsWrite},
		Audiences: []string{AudienceHarness, AudienceBoax},
	})
	if err == nil {
		t.Fatal("a principal holding both the read-only and the write scope was created")
	}
}

func TestDiagnosticsTokenCarriesClaimsAndTheMintIsAudited(t *testing.T) {
	f := newDiagnosticsFixture(t)
	created := f.principal(t, "investigator", []string{ScopeDiagnosticsRead}, []string{AudienceHarness})
	ctx := f.ctxFor(created.Secret, AudienceHarness, "investigate the 500 spike", "trace-diag-01")

	request, err := f.storage.ClientCredentialsTokenRequest(ctx, created.Principal.ClientID, []string{ScopeDiagnosticsRead})
	if err != nil {
		t.Fatalf("ClientCredentialsTokenRequest: %v", err)
	}

	// The library signs sub from GetSubject and aud from GetAudience; these two
	// are the actor and the resource the fleet verifies.
	if got := request.GetSubject(); got != created.Principal.ID.String() {
		t.Errorf("sub = %q, want the principal row id %q — no user is impersonated", got, created.Principal.ID)
	}
	if got := request.GetAudience(); !slices.Equal(got, []string{AudienceHarness}) {
		t.Errorf("aud = %v, want [harness]", got)
	}

	claims, err := f.storage.GetPrivateClaimsFromRequest(ctx, request, request.GetScopes())
	if err != nil {
		t.Fatalf("GetPrivateClaimsFromRequest: %v", err)
	}
	wantClaims := map[string]string{
		"scope":      ScopeDiagnosticsRead,
		"account_id": f.account.String(),
		"kind":       "service",
		"reason":     "investigate the 500 spike",
		"trace_id":   "trace-diag-01",
	}
	for name, want := range wantClaims {
		if got := claimField(claims, name); got != want {
			t.Errorf("claim %s = %q, want %q", name, got, want)
		}
	}
	if _, present := claims["sandbox_id"]; present {
		t.Error("a diagnostics token carries a sandbox_id, which belongs to a tunnel token")
	}

	jti, expiresAt, err := f.storage.CreateAccessToken(ctx, request)
	if err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	if jti == "" {
		t.Error("no jti was minted")
	}
	if want := storeTestNow.Add(AccessTokenTTL); !expiresAt.Equal(want) {
		t.Errorf("exp = %s, want %s", expiresAt, want)
	}

	// The audit record is written by the mint itself; read it back from the
	// real outbox table rather than trusting a fake appender.
	var raw []byte
	err = f.pool.QueryRow(ctx,
		`SELECT payload FROM outbox_events WHERE type = $1 AND subject = $2 ORDER BY occurred_at DESC LIMIT 1`,
		outbox.EventServicePrincipalTokenMinted, created.Principal.ID.String()).Scan(&raw)
	if err != nil {
		t.Fatalf("no audit event for the mint: %v", err)
	}
	var payload struct {
		AccountID string `json:"account_id"`
		ActorID   string `json:"actor_id"`
		Scope     string `json:"scope"`
		Audience  string `json:"audience"`
		Reason    string `json:"reason"`
		TraceID   string `json:"trace_id"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("the audit payload does not parse: %v", err)
	}
	if payload.AccountID != f.account.String() {
		t.Errorf("audit account_id = %q, want %q", payload.AccountID, f.account)
	}
	if payload.ActorID != created.Principal.ID.String() {
		t.Errorf("audit actor_id = %q, want %q", payload.ActorID, created.Principal.ID)
	}
	if payload.Scope != ScopeDiagnosticsRead || payload.Audience != AudienceHarness {
		t.Errorf("audit scope/audience = %q/%q", payload.Scope, payload.Audience)
	}
	if payload.Reason != "investigate the 500 spike" || payload.TraceID != "trace-diag-01" {
		t.Errorf("audit reason/trace_id = %q/%q", payload.Reason, payload.TraceID)
	}
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "digest") {
		t.Error("the audit record carries a credential or a digest")
	}
}

func claimField(claims map[string]any, name string) string {
	value, ok := claims[name]
	if !ok {
		return ""
	}
	text, _ := value.(string)
	return text
}
