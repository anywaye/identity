package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/oidc"
)

// The token endpoint is where a caller's reason and correlation id enter the
// system. These tests drive the real middleware and read the real context
// helpers; a fake next handler is the observer, not a fake of the code under
// test.

func TestTokenRequestContextThreadsReasonAndTraceIDForClientCredentials(t *testing.T) {
	form := url.Values{
		"grant_type": {"client_credentials"},
		"audience":   {oidc.AudienceHarness},
		"reason":     {"investigate the 500 spike"},
	}
	req := httptest.NewRequest(http.MethodPost, oidc.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Trace-Id", "trace-diag-01")
	req.SetBasicAuth("client-diag", "a-secret")

	var reason, traceID, audience, digest string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reason = oidc.TokenReason(r.Context())
		traceID = oidc.TokenTraceID(r.Context())
		audience = oidc.TokenAudience(r.Context())
		digest = oidc.TokenDigestFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	tokenRequestContext(next).ServeHTTP(httptest.NewRecorder(), req)

	if reason != "investigate the 500 spike" {
		t.Errorf("reason = %q", reason)
	}
	if traceID != "trace-diag-01" {
		t.Errorf("trace_id = %q, want the X-Trace-Id header", traceID)
	}
	if audience != oidc.AudienceHarness {
		t.Errorf("audience = %q", audience)
	}
	if digest != oidc.SecretDigest("a-secret") {
		t.Error("the presented secret was not digested into the context")
	}
}

func TestTokenRequestContextLeavesOtherGrantsUntouched(t *testing.T) {
	form := url.Values{
		"grant_type": {"authorization_code"},
		"audience":   {oidc.AudienceHarness},
		"reason":     {"not a machine grant"},
	}
	req := httptest.NewRequest(http.MethodPost, oidc.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Trace-Id", "trace-diag-01")

	var reason, traceID, audience string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reason = oidc.TokenReason(r.Context())
		traceID = oidc.TokenTraceID(r.Context())
		audience = oidc.TokenAudience(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	tokenRequestContext(next).ServeHTTP(httptest.NewRecorder(), req)

	if reason != "" || traceID != "" || audience != "" {
		t.Errorf("a non-machine grant carried machine context: reason=%q trace_id=%q audience=%q",
			reason, traceID, audience)
	}
	if got := req.Header.Get("X-Trace-Id"); got != "trace-diag-01" {
		t.Errorf("the middleware consumed the caller's header: %q", got)
	}
}
