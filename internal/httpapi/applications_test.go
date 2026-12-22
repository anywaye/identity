package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/anywaye/identity/internal/applications"
	"github.com/anywaye/identity/internal/platform/id"
)

func applicationFixture(t *testing.T) (http.Handler, *fakeApplications) {
	t.Helper()

	apps := newFakeApplications()
	faithful := newFakeAuth()
	faithful.user.IsStaff = true

	return New(nil,
		WithAuth(faithful),
		WithApplications(apps),
		WithLogger(slogLogger(&recordingHandler{})),
	), apps
}

func sendApplication(t *testing.T, h http.Handler, method, target, credential, body string) *httptest.ResponseRecorder {
	t.Helper()

	var reader *bytes.Reader
	if body != "" {
		reader = bytes.NewReader([]byte(body))
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequestWithContext(context.Background(), method, target, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeApplication(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()

	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body, err)
	}
	return out
}

func TestApplicationResponsesCarryTenantIDAndAllowedRedirectBases(t *testing.T) {
	h, apps := applicationFixture(t)
	tenantID := id.MustNew().String()
	apps.apps[0].TenantID = applicationTestID(t, tenantID)
	apps.apps[0].AllowedRedirectBases = []string{"https://anywaye.com", "https://www.anywaye.com"}

	for _, tc := range []struct {
		name   string
		method string
		target string
	}{
		{"list", http.MethodGet, "/v1/applications"},
		{"get", http.MethodGet, "/v1/applications/anywaye"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := sendApplication(t, h, tc.method, tc.target, "", "")
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s = %d, want 200; body: %s", tc.method, tc.target, rec.Code, rec.Body)
			}
			var entries []map[string]any
			if tc.name == "get" {
				entries = []map[string]any{decodeApplication(t, rec)}
			} else {
				if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
					t.Fatalf("decoding list body: %v", err)
				}
			}
			if len(entries) != 1 {
				t.Fatalf("got %d application(s), want 1", len(entries))
			}
			entry := entries[0]
			if entry["tenant_id"] != tenantID {
				t.Errorf("tenant_id = %v, want %s", entry["tenant_id"], tenantID)
			}
			bases, ok := entry["allowed_redirect_bases"].([]any)
			if !ok || len(bases) != 2 || bases[0] != "https://anywaye.com" || bases[1] != "https://www.anywaye.com" {
				t.Errorf("allowed_redirect_bases = %v, want the two anywaye origins", entry["allowed_redirect_bases"])
			}
		})
	}
}

func TestAnApplicationWithNoRedirectBasesSerialisesAnEmptyArray(t *testing.T) {
	h, _ := applicationFixture(t)

	rec := sendApplication(t, h, http.MethodGet, "/v1/applications/anywaye", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	entry := decodeApplication(t, rec)
	bases, ok := entry["allowed_redirect_bases"].([]any)
	if !ok || len(bases) != 0 {
		t.Errorf("allowed_redirect_bases = %#v, want [] and not null", entry["allowed_redirect_bases"])
	}
	if entry["tenant_id"] != applications.DefaultTenantID {
		t.Errorf("tenant_id = %v, want the default tenant %s", entry["tenant_id"], applications.DefaultTenantID)
	}
}

func TestStaffCreateAndPatchValidateTenantIDAndAllowedRedirectBases(t *testing.T) {
	tenantID := id.MustNew().String()

	tests := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
		wantField  string
	}{
		{
			name:       "create with a tenant and bare origins",
			method:     http.MethodPost,
			target:     "/v1/applications",
			body:       `{"key":"kawibot","name":"Kawibot","kind":"web","domain":"kawibot.com","tenant_id":"` + tenantID + `","allowed_redirect_bases":["https://kawibot.com/","https://www.kawibot.com"]}`,
			wantStatus: http.StatusCreated,
		},
		{
			name:       "create with a malformed tenant id",
			method:     http.MethodPost,
			target:     "/v1/applications",
			body:       `{"key":"kawibot","name":"Kawibot","domain":"kawibot.com","tenant_id":"not-a-uuid"}`,
			wantStatus: http.StatusUnprocessableEntity,
			wantField:  "tenant_id",
		},
		{
			name:       "create with a path in allowed_redirect_bases",
			method:     http.MethodPost,
			target:     "/v1/applications",
			body:       `{"key":"kawibot","name":"Kawibot","domain":"kawibot.com","allowed_redirect_bases":["https://kawibot.com/callback"]}`,
			wantStatus: http.StatusUnprocessableEntity,
			wantField:  "allowed_redirect_bases",
		},
		{
			name:       "patch with bare origins",
			method:     http.MethodPatch,
			target:     "/v1/applications/anywaye",
			body:       `{"name":"Anywaye","domain":"anywaye.com","allowed_redirect_bases":["https://anywaye.com"]}`,
			wantStatus: http.StatusOK,
		},
		{
			name:       "patch with userinfo in allowed_redirect_bases",
			method:     http.MethodPatch,
			target:     "/v1/applications/anywaye",
			body:       `{"name":"Anywaye","domain":"anywaye.com","allowed_redirect_bases":["https://user@anywaye.com"]}`,
			wantStatus: http.StatusUnprocessableEntity,
			wantField:  "allowed_redirect_bases",
		},
		{
			name:       "tenant cannot be reassigned by patch",
			method:     http.MethodPatch,
			target:     "/v1/applications/anywaye",
			body:       `{"name":"Anywaye","domain":"anywaye.com","tenant_id":"` + tenantID + `"}`,
			wantStatus: http.StatusUnprocessableEntity,
			wantField:  "tenant_id",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := applicationFixture(t)
			rec := sendApplication(t, h, tc.method, tc.target, "a-session-token", tc.body)
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s %s = %d, want %d; body: %s", tc.method, tc.target, rec.Code, tc.wantStatus, rec.Body)
			}
			entry := decodeApplication(t, rec)
			if tc.wantField != "" {
				problem, ok := entry["detail"].(string)
				if !ok || !bytes.Contains([]byte(problem), []byte(tc.wantField)) {
					t.Errorf("problem detail = %v, want it to name %q", entry["detail"], tc.wantField)
				}
				return
			}
			if tc.method == http.MethodPost && entry["tenant_id"] != tenantID {
				t.Errorf("created tenant_id = %v, want %s", entry["tenant_id"], tenantID)
			}
			if tc.method == http.MethodPost {
				bases, ok := entry["allowed_redirect_bases"].([]any)
				if !ok || len(bases) != 2 || bases[0] != "https://kawibot.com" {
					t.Errorf("created allowed_redirect_bases = %v, want the normalised origins", entry["allowed_redirect_bases"])
				}
			}
			if tc.method == http.MethodPatch {
				bases, ok := entry["allowed_redirect_bases"].([]any)
				if !ok || len(bases) != 1 || bases[0] != "https://anywaye.com" {
					t.Errorf("patched allowed_redirect_bases = %v, want one anywaye origin", entry["allowed_redirect_bases"])
				}
			}
		})
	}
}

func TestAnonymousApplicationWritesAreStillRefused(t *testing.T) {
	h, _ := applicationFixture(t)

	rec := sendApplication(t, h, http.MethodPost, "/v1/applications", "", `{"key":"x","name":"X","domain":"x.com"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous POST /v1/applications = %d, want 401; body: %s", rec.Code, rec.Body)
	}
}

func applicationTestID(t *testing.T, s string) id.UUID {
	t.Helper()

	u, err := id.Parse(s)
	if err != nil {
		t.Fatalf("parsing %q: %v", s, err)
	}
	return u
}
