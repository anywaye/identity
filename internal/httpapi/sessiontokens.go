package httpapi

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/anywaye/identity/internal/apikeys"
	"github.com/anywaye/identity/internal/oidc"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

type mintSessionTokenRequest struct {
	AccountID   string `json:"account_id"`
	Audience    string `json:"audience"`
	RunID       string `json:"run_id,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Application string `json:"application,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
}

type mintedSessionTokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

const (
	codeTokenFieldRequired    = "required"
	codeTokenFieldInvalid     = "invalid"
	codeTokenFieldUnsupported = apikeys.CodeUnsupported

	// harnessAudience is the only audience this exchange signs run claims for.
	// Other audiences keep the original minimal claim set, byte for byte.
	harnessAudience = "harness"
)

var (
	sessionTokenAudiencePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	// A run id is chosen by the website that started the run. It is opaque to
	// identity, but bounded and printable: it is signed into a token that
	// travels through logs and a verifier parses it on every request.
	harnessRunIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

func (o options) registerSessionTokenRoutes(r chiRouter) {
	r.Post("/v1/session/tokens", o.sessionCredentialOnly(o.handleMintSessionToken))
}

func (o options) handleMintSessionToken(w http.ResponseWriter, r *http.Request) {
	user, ok := o.currentUser(w, r)
	if !ok {
		return
	}

	var body *mintSessionTokenRequest
	if !decodeBody(w, r, &body) {
		return
	}

	if body.AccountID == "" {
		o.refuseSessionTokenField(w, r, "account_id", codeTokenFieldRequired)
		return
	}
	accountID, err := id.Parse(body.AccountID)
	if err != nil {
		o.refuseSessionTokenField(w, r, "account_id", codeTokenFieldInvalid)
		return
	}

	if !sessionTokenAudiencePattern.MatchString(body.Audience) {
		o.refuseSessionTokenField(w, r, "audience", codeTokenFieldInvalid)
		return
	}

	runID, scope, fieldError := harnessRunClaims(body)
	if fieldError != nil {
		o.refuseSessionTokenField(w, r, fieldError.Field, fieldError.Code)
		return
	}

	if _, _, err := o.tenancy.Get(r.Context(), accountID, user.ID); err != nil {
		o.writeTenancyError(w, r, err)
		return
	}

	var minted oidc.MintedToken
	if body.Audience == harnessAudience {
		minted, err = o.oidc.MintHarnessRunToken(user.ID, accountID, tenants.TenantIDFromContext(r.Context()), runID, scope, o.clk.Now())
	} else {
		minted, err = o.oidc.MintAccountToken(user.ID, accountID, tenants.TenantIDFromContext(r.Context()), body.Audience, o.clk.Now())
	}
	if err != nil {
		unexpected(w, r, o.logger, err)
		return
	}

	writeJSON(w, http.StatusOK, mintedSessionTokenResponse{Token: minted.Token, ExpiresAt: minted.ExpiresAt})
}

// harnessRunClaims decides whether this request asks for a harness run token
// and, if so, resolves the capability set before the membership is even read.
//
// The two run fields are REFUSED on every other audience: a run id on a billing
// token would give a receiver a second, unreviewed answer to "which request is
// this", and the old claim set is kept exactly as it was. For harness, both
// fields are required — an explicit capability is the point of the audience,
// not an optional decoration. The vocabulary is apikeys' closed set, so a
// session cannot mint itself a capability nobody has curated, and the two
// operator scopes are excluded: a browser session may not escalate into a
// deployment-wide credential by asking for one in a request body.
func harnessRunClaims(body *mintSessionTokenRequest) (string, string, *FieldError) {
	if body.Audience != harnessAudience {
		if body.RunID != "" {
			return "", "", &FieldError{Field: "run_id", Code: codeTokenFieldInvalid}
		}
		if body.Scope != "" {
			return "", "", &FieldError{Field: "scope", Code: codeTokenFieldInvalid}
		}
		return "", "", nil
	}

	if body.RunID == "" {
		return "", "", &FieldError{Field: "run_id", Code: codeTokenFieldRequired}
	}
	if !harnessRunIDPattern.MatchString(body.RunID) {
		return "", "", &FieldError{Field: "run_id", Code: codeTokenFieldInvalid}
	}

	granted, err := apikeys.ValidateScopes(strings.Fields(body.Scope))
	if err != nil {
		var invalid *apikeys.FieldError
		if errors.As(err, &invalid) {
			code := invalid.Code
			if code == apikeys.CodeRequired {
				code = codeTokenFieldRequired
			}
			return "", "", &FieldError{Field: "scope", Code: code}
		}
		return "", "", &FieldError{Field: "scope", Code: codeTokenFieldInvalid}
	}
	for _, scope := range granted {
		if scope == apikeys.ScopeUsersDisable || scope == apikeys.ScopeTokensIntrospect {
			return "", "", &FieldError{Field: "scope", Code: codeTokenFieldUnsupported}
		}
	}

	return body.RunID, strings.Join(granted, " "), nil
}

func (o options) refuseSessionTokenField(w http.ResponseWriter, r *http.Request, field, code string) {
	writeProblem(w, r, newProblem(http.StatusUnprocessableEntity, CodeValidationFailed).
		withDetail("the request has an invalid field").
		withFieldErrors([]FieldError{{Field: field, Code: code}}))
}
