package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/auth"
)

type confirmingSocial struct {
	*fakeSocial
	inputs []auth.SocialLinkConfirmInput
	result auth.LoginResult
	err    error
}

func (s *confirmingSocial) ConfirmSocialLink(_ context.Context, in auth.SocialLinkConfirmInput) (auth.LoginResult, error) {
	s.inputs = append(s.inputs, in)
	return s.result, s.err
}

func TestTheConfirmationRouteMintsTheOrdinarySessionShape(t *testing.T) {
	t.Parallel()

	expires := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	social := &confirmingSocial{
		fakeSocial: newFakeSocial(),
		result:     auth.LoginResult{Token: "session-token", ExpiresAt: expires},
	}
	handler := New(nil, WithAuth(newFakeAuth()), WithSocial(social))

	rec := sendWith(t, handler, http.MethodPost, "/v1/social-link/confirm", "", "", `{"token":"proof-token"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	var body sessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the session body is not JSON: %v", err)
	}
	if body.Token != "session-token" || !body.ExpiresAt.Equal(expires) {
		t.Errorf("body = %+v, want the same {token, expires_at} POST /v1/session answers", body)
	}
	if cookie := cookieNamed(rec, SessionCookieName); cookie == nil || cookie.Value != "session-token" {
		t.Errorf("the confirmation set no %s cookie; a client that adopts the 200 session "+
			"would not be signed in", SessionCookieName)
	}
	if len(social.inputs) != 1 || social.inputs[0].Token != "proof-token" {
		t.Fatalf("the use case saw %+v, want the mailed token", social.inputs)
	}
}

func TestTheConfirmationRouteRefusesDeadTokensWithoutMintingASession(t *testing.T) {
	t.Parallel()

	social := &confirmingSocial{fakeSocial: newFakeSocial(), err: auth.ErrSocialLinkTokenNotFound}
	handler := New(nil, WithAuth(newFakeAuth()), WithSocial(social))

	rec := sendWith(t, handler, http.MethodPost, "/v1/social-link/confirm", "", "", `{"token":"dead"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("a dead proof = %d, want 404; body: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Errorf("Content-Type = %q, want a problem document", rec.Header().Get("Content-Type"))
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("the problem is not JSON: %v", err)
	}
	if problem.Code != CodeNotFound {
		t.Errorf("code = %q, want %q", problem.Code, CodeNotFound)
	}
	if cookie := cookieNamed(rec, SessionCookieName); cookie != nil {
		t.Errorf("a refused confirmation set a session cookie")
	}
}

func TestTheConfirmationRouteNeverNeedsAPassword(t *testing.T) {
	t.Parallel()

	social := &confirmingSocial{fakeSocial: newFakeSocial(), err: errors.New("unused")}
	handler := New(nil, WithAuth(newFakeAuth()), WithSocial(social))

	for _, body := range []string{`{}`, `{"token":""}`, `{"token":"   "}`} {
		rec := sendWith(t, handler, http.MethodPost, "/v1/social-link/confirm", "", "", body)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d, want 422 without asking for a password; body: %s", body, rec.Code, rec.Body)
		}
		if len(social.inputs) != 0 {
			t.Fatalf("a malformed body reached the use case")
		}
	}
}

func TestTheCallbackProblemNamesTheCodeAndNoAddress(t *testing.T) {
	t.Parallel()

	o := options{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/oauth/google/callback", nil)
	o.writeSocialError(rec, req, auth.ErrSocialLinkConfirmationSent)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
	var problem struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("the problem is not JSON: %v", err)
	}
	if problem.Code != CodeLinkConfirmationSent {
		t.Errorf("code = %q, want %q", problem.Code, CodeLinkConfirmationSent)
	}
	if !strings.Contains(strings.ToLower(problem.Detail), "check your email") {
		t.Errorf("detail = %q, want it to tell the client to check email", problem.Detail)
	}
	if strings.Contains(problem.Detail, "@") {
		t.Errorf("detail = %q, which names an address the callback need not repeat", problem.Detail)
	}
	if cookie := cookieNamed(rec, SessionCookieName); cookie != nil {
		t.Errorf("the proof-sent refusal minted a session")
	}
}
