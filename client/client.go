package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	openapiTypes "github.com/oapi-codegen/runtime/types"

	"github.com/anywaye/identity/client/generated"
)

// DefaultTimeout bounds a request when the caller sets none.
//
// Not `http.Client`'s zero value, which means "no timeout at all": a client for the
// platform's security boundary that can hang forever on a socket is a resource leak
// with a credential attached. Thirty seconds is generous for every operation in
// this document — all forty-three are row reads, row writes, and one argon2id
// verification — and short enough that a caller is not left holding a goroutine.
const DefaultTimeout = 30 * time.Second

const maxResponseBytes = 8 << 20

// Options configures a Client.
//
// A struct so a caller names what they set, and so the next field is additive rather
// than a positional argument somebody has to remember the order of.
type Options struct {
	BaseURL string

	Token string

	Timeout time.Duration

	LookupEnv LookupEnv

	HTTPClient *http.Client
}

// Client is the hand-written anywaye identity client.
//
// Immutable after construction: every method takes a context and returns, and
// nothing mutates the struct. One Client may therefore be shared across goroutines
// with no locking, which is worth stating because it is not Go's default. The
// embedded `*http.Client` is safe for concurrent use and the token is read-only, so
// the only thing that could break this is a cache or a counter added later — and
// `TestTheClientIsSafeForConcurrentUse` runs calls under `-race` to keep that
// honest rather than assumed.
// There is NO `token` field, and that is the security design rather than an
// oversight. Every `fmt` verb prints a struct's exported fields by value under
// `%#v`, so a `token string` field would be a credential leak to `fmt.Printf("%#v",
// client)` — a verb that does not consult `String()` and cannot be intercepted.
//
// The credential therefore exists only inside two closures' environments: the one
// `redactor` holds and the request editor installed on the transport. Go renders a
// func value as `(func(...))(0xADDR)` for EVERY verb, so no formatting path can print
// what a closure captured. `String()` below covers the four verbs `fmt` would
// otherwise route to a default struct rendering, and the closures are what make
// `%#v` safe too.
//
// `hasCredential` is a bool rather than a second copy of the token for the same
// reason.
type Client struct {
	baseURL string

	hasCredential bool

	transport Transport

	redactor Redactor
}

// String makes this client safe to print.
//
// `fmt` calls this for `%v`, `%+v`, `%s` and `%q`, which together are effectively
// every way a value reaches a log line. It reports the two things a reader of a log
// needs — where requests go, and whether this client holds a credential — and
// deliberately does NOT print the transport, whose pointer is noise and whose
// request editors close over the token.
//
// `%#v` bypasses this method by design in Go, and cannot be intercepted; that is why
// the credential is in closures rather than in a field. See the type's comment.
func (c *Client) String() string {
	credential := "no credential"
	if c.hasCredential {
		credential = "a credential, redacted"
	}
	return "client.Client{baseURL: " + c.redactor.String(c.baseURL) +
		", holds " + credential + "}"
}

// New builds a client.
//
// The base URL is resolved eagerly rather than per request, so a missing one is a
// construction-time error naming the variable to set rather than a connection refused
// on the fifth call from a function that has nothing to do with configuration.
//
// A credential `ClassifyCredential` refuses fails here too, for the same reason: a
// credential carrying a newline is a configuration mistake, and finding it at
// construction is worth more than a 401 from a service hours later.
func New(opts Options) (*Client, error) {
	base, err := ResolveBaseURL(BaseURLOptions{BaseURL: opts.BaseURL, LookupEnv: opts.LookupEnv})
	if err != nil {
		return nil, err
	}

	if opts.Token != "" {
		if _, err := ClassifyCredential(opts.Token); err != nil {
			return nil, err
		}
	}

	transport, err := newTransport(base, opts.Token)
	if err != nil {
		return nil, err
	}

	return &Client{
		baseURL:       base,
		hasCredential: opts.Token != "",
		transport:     transport,
		redactor:      NewRedactor(opts.Token),
	}, nil
}

// BaseURL is where this client sends requests.
//
// Exported because a self-hoster debugging a misconfiguration needs to see which
// value won. There is deliberately no `Token()` and no `String()`: an accessor that
// returns a credential is an accessor somebody will put in a log.
func (c *Client) BaseURL() string { return c.baseURL }

// HasCredential reports whether this client holds one, without revealing it.
//
// A caller that needs to branch on "am I authenticated" gets an answer and not the
// thing itself, which is the whole difference between a useful accessor and a
// credential in somebody's structured log.
func (c *Client) HasCredential() bool { return c.hasCredential }

// Transport returns the underlying generated client.
//
// **Errors from it are not typed.** It hands back `*http.Response`, so a 401 is a
// response rather than a `*UnauthenticatedError`, and a caller using this is back to
// reading statuses.
//
// It exists for one reason: an operation added to `openapi/v1.yaml` after this
// client was generated. That is a real and expected event — the drift gate makes it
// visible rather than preventing it, and this hatch is what makes it acceptable.
func (c *Client) Transport() Transport { return c.transport }

func call[Out any](
	c *Client,
	operation string,
	send func() (*http.Response, error),
	out *Out,
) error {
	res, err := send()
	if err != nil {
		return c.transportError(operation, err)
	}
	defer closeBody(res)

	body, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if len(body) > maxResponseBytes {
		return &CallError{
			Operation: operation,
			Status:    res.StatusCode,
			redactor:  c.redactor,
			message: "the response exceeded this client's " +
				itoa(maxResponseBytes) + "-byte limit for a single body. Nothing in this " +
				"document is that large, so this is a misconfigured or impersonating endpoint.",
		}
	}

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return ProblemFrom(operation, res.StatusCode, res.Header.Get("Content-Type"),
			res.Header.Get(RetryAfterHeader), body, c.redactor)
	}

	if readErr != nil {
		return &CallError{
			Operation: operation,
			Status:    res.StatusCode,
			redactor:  c.redactor,
			message:   c.redactor.String("the response body could not be read: " + readErr.Error()),
		}
	}

	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}

	if err := json.Unmarshal(body, out); err != nil {
		return &CallError{
			Operation: operation,
			Status:    res.StatusCode,
			redactor:  c.redactor,
			message: "the response was 2xx but its body is not the result the contract " +
				"promises for " + operation + ": " + c.redactor.String(err.Error()),
		}
	}

	return nil
}

func callVoid(ctx context.Context, c *Client, operation string, send func() (*http.Response, error)) error {
	return call[struct{}](c, operation, send, nil)
}

// Liveness answers whether the process is running, without touching a dependency.
// Corresponds to `GET /healthz`.
func (c *Client) Liveness(ctx context.Context) (*generated.Health, error) {
	var out generated.Health
	err := call(c, "liveness", func() (*http.Response, error) {
		return c.transport.Liveness(ctx)
	}, &out)
	return &out, err
}

// Readiness answers whether the process can serve traffic. Corresponds to
// `GET /readyz`.
//
// Its 503 is `{status, deps}` rather than a problem document — this repository's
// document records that as known gap 4, a conflict with core's conventions — so a
// failing probe arrives as `errUnavailable` rather than a `*ProblemError`, which is
// the honest reading: a dependency being down is the definition of retryable.
func (c *Client) Readiness(ctx context.Context) (*generated.Health, error) {
	var out generated.Health
	err := call(c, "readiness", func() (*http.Response, error) {
		return c.transport.Readiness(ctx)
	}, &out)

	var call *CallError
	if errors.As(err, &call) && call.Status == http.StatusServiceUnavailable {
		return nil, ErrUnavailable
	}
	return &out, err
}

// MintSignupTimestamp hands out a fresh signed timestamp pair for the signup
// form. Corresponds to `POST /v1/signup-timestamp`.
//
// The pair is a bearer credential with a one-hour window: the form carries it on
// `POST /v1/users`, where the same secret verifies it and refuses a forged,
// instant or expired pair with the same generic `422` as any other validation
// failure. A caller that loses a pair mints another.
func (c *Client) MintSignupTimestamp(ctx context.Context) (*generated.SignupTimestamp, error) {
	var out generated.SignupTimestamp
	err := call(c, "mint_signup_timestamp", func() (*http.Response, error) {
		return c.transport.MintSignupTimestamp(ctx)
	}, &out)
	return &out, err
}

// RegisterUser creates a user. Corresponds to `POST /v1/users`.
//
// **A REGISTRATION WITHOUT A SIGNUP TIMESTAMP IS REFUSED**, so this method
// returns a `*ValidationError` for every body it is handed. It is kept — it is
// the shape of the documented operation and every other consumer of this client
// depends on it existing — but `RegisterUserWithSignupTimestamp` is the method a
// form uses, and the reason is below.
func (c *Client) RegisterUser(ctx context.Context, body generated.RegisterUserJSONRequestBody) (*generated.User, error) {
	var out generated.User
	err := call(c, "registerUser", func() (*http.Response, error) {
		return c.transport.RegisterUser(ctx, body)
	}, &out)
	return &out, err
}

// RegisterUserWithSignupTimestamp creates a user carrying a signed timestamp
// pair, which is what `POST /v1/users` requires. Corresponds to the same
// operation, with the pair the generated body type cannot carry.
//
// # WHY THIS EXISTS RATHER THAN TWO FIELDS ON RegisterRequest
//
// The pair is DELIBERATELY ABSENT from `openapi/v1.yaml`, on the same reasoning
// the honeypot field is: a bot defense documented in the contract is a bot
// defense the next bot reads around. `generated.RegisterRequest` is generated
// FROM that document, so the pair cannot be a field on it, and a Go consumer
// using `RegisterUser` alone would be refused by every registration this service
// serves. That is a break in the committed client introduced by a protection,
// and the hand-written wrapper is where the tree puts the seam between "what the
// document says" and "what a caller actually needs" — the same place `MintSignupTimestamp`
// sits.
//
// # IT IS A REQUEST EDITOR, AND THAT IS THE GENERATOR'S OWN SEAM
//
// The pair is added to the marshaled body by a `RequestEditorFn`, so the request
// this builds is the documented request plus two fields, and the generated
// client's status handling, body closing and error typing are reused rather than
// re-implemented. A hand-written `http.NewRequest` here would be a second
// transport in a package whose whole argument is that there is one.
func (c *Client) RegisterUserWithSignupTimestamp(
	ctx context.Context,
	body generated.RegisterUserJSONRequestBody,
	pair generated.SignupTimestamp,
) (*generated.User, error) {
	editor := withSignupTimestamp(pair)
	if err := editor(ctx, probeRequestEditorInput(ctx, body)); err != nil {
		return nil, &CallError{
			Operation: "registerUser",
			redactor:  c.redactor,
			message: c.redactor.String("the signup timestamp could not be added to the " +
				"registration body: " + err.Error()),
		}
	}

	var out generated.User
	err := call(c, "registerUser", func() (*http.Response, error) {
		return c.transport.RegisterUser(ctx, body, editor)
	}, &out)
	return &out, err
}

func probeRequestEditorInput(ctx context.Context, body generated.RegisterUserJSONRequestBody) *http.Request {
	encoded, err := json.Marshal(body)
	if err != nil {
		encoded = nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://identity.invalid/v1/users", bytes.NewReader(encoded))
	if err != nil {
		return &http.Request{Method: http.MethodPost, Body: http.NoBody}
	}
	return req
}

func withSignupTimestamp(pair generated.SignupTimestamp) generated.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		if req.Body == nil {
			return fmt.Errorf("the registration request has no body to add the signup timestamp to")
		}

		sent, err := io.ReadAll(io.LimitReader(req.Body, maxResponseBytes+1))
		if err != nil {
			return fmt.Errorf("reading the registration body to add the signup timestamp: %w", err)
		}
		if len(sent) > maxResponseBytes {
			return fmt.Errorf("the registration body is over this client's %d-byte limit", maxResponseBytes)
		}
		if len(bytes.TrimSpace(sent)) == 0 {
			return fmt.Errorf("the registration request has an empty body to add the signup " +
				"timestamp to")
		}

		var fields map[string]json.RawMessage
		if err := json.Unmarshal(sent, &fields); err != nil {
			return fmt.Errorf("the registration body is not a JSON object, so the signup "+
				"timestamp cannot be added to it: %w", err)
		}
		if fields == nil {
			return fmt.Errorf("the registration body is JSON null, so the signup timestamp cannot " +
				"be added to it")
		}

		timestamp, err := json.Marshal(pair.Timestamp)
		if err != nil {
			return fmt.Errorf("encoding the signup timestamp: %w", err)
		}
		signature, err := json.Marshal(pair.Signature)
		if err != nil {
			return fmt.Errorf("encoding the signup signature: %w", err)
		}
		fields["timestamp"] = timestamp
		fields["signature"] = signature

		rewritten, err := json.Marshal(fields)
		if err != nil {
			return fmt.Errorf("re-encoding the registration body: %w", err)
		}

		req.Body = io.NopCloser(bytes.NewReader(rewritten))
		req.ContentLength = int64(len(rewritten))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(rewritten)), nil
		}
		return nil
	}
}

// CreateSession logs in. Corresponds to `POST /v1/session`.
//
// **The 202 is not a session.** An account with a second factor gets a challenge
// back and no token, and the document says so explicitly: "there is no `token` field
// in this schema, and that is deliberate". A caller who treats a 202 as a login
// success is holding an unauthenticated client, so the 202 is an error — a
// `*MFARequiredError` carrying the challenge — and the one caller who should handle
// it does so with `errors.As`.
//
// `POST /v1/session` is also the one mutating POST in this document that accepts no
// `Idempotency-Key`, on purpose: a login is not safely repeatable, since retrying it
// mints a second session rather than returning the first. Which is why this package
// retries nothing.
func (c *Client) CreateSession(ctx context.Context, body generated.LoginRequest) (*generated.Session, error) {
	var session generated.Session
	var challenge generated.MFAChallenge

	res, err := c.transport.CreateSession(ctx, body)
	if err != nil {
		return nil, c.transportError("createSession", err)
	}
	defer closeBody(res)

	payload, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, ProblemFrom("createSession", res.StatusCode,
			res.Header.Get("Content-Type"), res.Header.Get(RetryAfterHeader), payload, c.redactor)
	}
	if readErr != nil {
		return nil, &CallError{
			Operation: "createSession", Status: res.StatusCode, redactor: c.redactor,
			message: c.redactor.String("the response body could not be read: " + readErr.Error()),
		}
	}

	if res.StatusCode == http.StatusAccepted {
		if err := json.Unmarshal(payload, &challenge); err != nil {
			return nil, &CallError{
				Operation: "createSession", Status: res.StatusCode, redactor: c.redactor,
				message: "the service answered 202 but its body is not an MFAChallenge: " +
					c.redactor.String(err.Error()),
			}
		}
		return nil, &MFARequiredError{
			CallError: CallError{
				Operation: "createSession", Status: res.StatusCode, redactor: c.redactor,
			},
			Challenge: challenge,
		}
	}

	if err := json.Unmarshal(payload, &session); err != nil {
		return nil, &CallError{
			Operation: "createSession", Status: res.StatusCode, redactor: c.redactor,
			message: "the response was 2xx but its body is not a Session: " +
				c.redactor.String(err.Error()),
		}
	}
	return &session, nil
}

func closeBody(res *http.Response) {
	_ = res.Body.Close()
}

func (c *Client) transportError(operation string, err error) error {
	return &CallError{
		Operation: operation,
		redactor:  c.redactor,
		message:   c.redactor.String(err.Error()),
	}
}

// DeleteSession revokes the session the presented credential names.
// Corresponds to `DELETE /v1/session`.
//
// Returns no value: the contract is a 204, and a method returning a `*Session` would
// invite a caller to read a revoked session's fields. A scoped API token is refused
// here with 403 rather than accepted, which is what `POST /v1/session` returning a
// `Session` value and not a token would otherwise invite somebody to try.
func (c *Client) DeleteSession(ctx context.Context) error {
	return callVoid(ctx, c, "deleteSession", func() (*http.Response, error) {
		return c.transport.DeleteSession(ctx)
	})
}

// ListSessions returns the caller's own live sessions. Corresponds to
// `GET /v1/sessions`.
//
// IT IS SESSION-ONLY, and a caller holding an api key gets a 403 rather than a
// list — which is worth saying here because this client's credential is attached
// once, for every call, so the mistake is available and it is silent until the
// server refuses it. `ListAPIKeys` is the operation a machine credential is FOR;
// this one is a person's own devices.
//
// THE RETURNED TYPE IS `[]generated.SessionSummary`, and that is the strongest
// guarantee in this document rather than an accident of naming: the summary schema
// has `additionalProperties: false` and no `token` property, so there is nothing on
// it to redact, and the client's credential-leak sweep has nothing to find because
// the server never sent one. A caller cannot log this value into a breach report.
func (c *Client) ListSessions(ctx context.Context) ([]generated.SessionSummary, error) {
	var out generated.SessionList
	err := call(c, "listSessions", func() (*http.Response, error) {
		return c.transport.ListSessions(ctx)
	}, &out)
	return out.Sessions, err
}

// DeleteSessionByID revokes one of the caller's own sessions. Corresponds to
// `DELETE /v1/sessions/{session_id}`.
//
// NOT `DeleteSession`, and the difference is the whole feature: that one ends the
// session this client is using, this one ends a session by the row id from
// `ListSessions`. The other devices are untouched either way — neither of these is
// "sign out everywhere".
//
// A 404 comes back as an `*UnknownProblemError` or a `*ProblemError` carrying
// `not_found`, and it is the answer for a session that does not exist, one that
// belongs to somebody else and one already revoked alike, so a caller cannot use
// this to ask whether an id is live anywhere in the deployment.
//
// Revoking the session THIS client is using is allowed and signs you out: the
// credential stops working on the next call. It does not clear a browser cookie,
// because the service is not told which session the request arrived on — see
// `Client.DeleteSession` for the route that does.
func (c *Client) DeleteSessionByID(ctx context.Context, sessionId openapiTypes.UUID) error {
	return callVoid(ctx, c, "deleteSessionById", func() (*http.Response, error) {
		return c.transport.DeleteSessionByID(ctx, sessionId)
	})
}

// ListConnectedAccounts returns the signed-in user's linked providers.
// Corresponds to `GET /v1/connected-accounts`.
//
// The schema has `additionalProperties: false` and only `id`, `provider` and
// `created_at`: the service never sends a token, digest, provider uid or email,
// so there is nothing on this type for a caller to log by accident. An empty
// result is an empty slice rather than nil, matching the wire's `[]`.
func (c *Client) ListConnectedAccounts(ctx context.Context) ([]generated.ConnectedAccount, error) {
	var out generated.ConnectedAccountList
	err := call(c, "listConnectedAccounts", func() (*http.Response, error) {
		return c.transport.ListConnectedAccounts(ctx)
	}, &out)
	return out.ConnectedAccounts, err
}

// DeleteConnectedAccount unlinks one of the caller's providers. Corresponds to
// `DELETE /v1/connected-accounts/{id}`.
//
// A 404 means the id was not one of this caller's links, and is also the answer
// for an id that never existed; the two are deliberately indistinguishable.
func (c *Client) DeleteConnectedAccount(ctx context.Context, id openapiTypes.UUID) error {
	return callVoid(ctx, c, "deleteConnectedAccount", func() (*http.Response, error) {
		return c.transport.DeleteConnectedAccount(ctx, id)
	})
}

// CompleteSecondFactor answers a second factor and starts the session. Corresponds
// to `POST /v1/session/mfa`.
func (c *Client) CompleteSecondFactor(ctx context.Context, body generated.CompleteSecondFactorJSONRequestBody) (*generated.Session, error) {
	var out generated.Session
	err := call(c, "completeSecondFactor", func() (*http.Response, error) {
		return c.transport.CompleteSecondFactor(ctx, body)
	}, &out)
	return &out, err
}

// MintSessionToken exchanges the caller's session for one account-scoped access
// token. Corresponds to `POST /v1/session/tokens`.
//
// **The account is named here and verified by the service**, and the token that
// comes back is bound to exactly that account — it is what a consumer that
// scopes by a single account (billing is the first) verifies off the published
// JWKS. A 404 means the caller is not a member of the named account (or it does
// not exist — one sentence for both, so this method cannot walk account ids).
// Session-only: a caller with an api key attached gets a 403, because a machine
// credential must not mint a token that asserts a person's identity.
func (c *Client) MintSessionToken(ctx context.Context, body generated.MintSessionTokenRequest) (*generated.MintedSessionToken, error) {
	var out generated.MintedSessionToken
	err := call(c, "mintSessionToken", func() (*http.Response, error) {
		return c.transport.MintSessionToken(ctx, body)
	}, &out)
	return &out, err
}

// GetMFAStatus reports whether the caller has a second factor. Corresponds to
// `GET /v1/mfa`.
func (c *Client) GetMFAStatus(ctx context.Context) (*generated.MFAStatus, error) {
	var out generated.MFAStatus
	err := call(c, "getMFAStatus", func() (*http.Response, error) {
		return c.transport.GetMFAStatus(ctx)
	}, &out)
	return &out, err
}

// StartMFAEnrollment generates a TOTP secret, unconfirmed. Corresponds to
// `POST /v1/mfa/enrollments`.
//
// The response carries the only copy of `secret` and `provisioning_uri` this service
// will ever produce for this enrollment, and it is not a session and not MFA — a
// pending enrollment is unread by the login path until `/confirm`. So this method
// returns the value and the caller is responsible for it; a client that logged it
// would be logging a second factor.
func (c *Client) StartMFAEnrollment(ctx context.Context, body generated.StartEnrollmentRequest) (*generated.StartedEnrollment, error) {
	var out generated.StartedEnrollment
	err := call(c, "startMFAEnrollment", func() (*http.Response, error) {
		return c.transport.StartMFAEnrollment(ctx, body)
	}, &out)
	return &out, err
}

// ConfirmMFAEnrollment proves a code can be produced, and makes MFA live. Corresponds
// to `POST /v1/mfa/enrollments/{enrollmentId}/confirm`.
//
// **Every session the user holds is revoked by this call, including the caller's
// own**, and the recovery codes in the response exist exactly once. Both are in the
// contract and neither is enforced by the client; they are stated here so a caller
// does not discover them from a 401.
func (c *Client) ConfirmMFAEnrollment(ctx context.Context, enrollmentId openapiTypes.UUID, body generated.ConfirmEnrollmentRequest) (*generated.ConfirmedEnrollment, error) {
	var out generated.ConfirmedEnrollment
	err := call(c, "confirmMFAEnrollment", func() (*http.Response, error) {
		return c.transport.ConfirmMFAEnrollment(ctx, enrollmentId, body)
	}, &out)
	return &out, err
}

// RegenerateMFARecoveryCodes issues a fresh set and destroys the old one.
// Corresponds to `POST /v1/mfa/recovery-codes`.
func (c *Client) RegenerateMFARecoveryCodes(ctx context.Context, body generated.FactorRequest) (*generated.RecoveryCodesResponse, error) {
	var out generated.RecoveryCodesResponse
	err := call(c, "regenerateMFARecoveryCodes", func() (*http.Response, error) {
		return c.transport.RegenerateMFARecoveryCodes(ctx, body)
	}, &out)
	return &out, err
}

// DisableMFA turns the second factor off. Corresponds to `DELETE /v1/mfa`.
//
// Also revokes every session the user holds. The contract is a 204 with no body, so
// this returns only an error.
func (c *Client) DisableMFA(ctx context.Context, body generated.FactorRequest) error {
	return callVoid(ctx, c, "disableMFA", func() (*http.Response, error) {
		return c.transport.DisableMFA(ctx, body)
	})
}

// GetCurrentUser resolves the presented credential. Corresponds to `GET /v1/me`.
func (c *Client) GetCurrentUser(ctx context.Context) (*generated.User, error) {
	var out generated.User
	err := call(c, "getCurrentUser", func() (*http.Response, error) {
		return c.transport.GetCurrentUser(ctx)
	}, &out)
	return &out, err
}

// UpdateCurrentUser sets or clears the caller's display name. Corresponds to
// `PATCH /v1/me`.
//
// A nil DisplayName — or a pointer to the empty string, which the handler
// decodes the same way — clears the name, returning the column to NULL. The
// name is trimmed before storing. There is no uniqueness constraint.
func (c *Client) UpdateCurrentUser(ctx context.Context, body generated.UpdateCurrentUserJSONRequestBody) (*generated.User, error) {
	var out generated.User
	err := call(c, "updateCurrentUser", func() (*http.Response, error) {
		return c.transport.UpdateCurrentUser(ctx, body)
	}, &out)
	return &out, err
}

// DeleteCurrentUser removes the authenticated user's own account. Corresponds to
// `DELETE /v1/me`.
//
// Returns no value, because the contract is a 204: there is nothing to describe
// once the resource is gone, and a method returning a deleted user would invite a
// caller to read fields off an account that no longer exists. The same shape as
// `DeleteSession`, and for the same reason.
//
// # THE 409 IS NOT SPECIAL-CASED HERE, AND THAT IS THE POINT
//
// A caller who solely owns a team account gets a 409 whose code is
// `account_ownership_conflict`, and this method returns it as the `*ProblemError`
// it is rather than translating it into a sentinel. That is `errors.go`'s design
// stated at the call site: `ProblemError` is an INTERFACE so that
// `errors.As(err, &problem)` works for every code including ones this build has
// never seen, and a per-operation sentinel would be the exact failure that design
// exists to prevent — a hierarchy that only catches the codes this build knows.
//
// So the caller does this, which works whether or not this build has heard of the
// code:
//
//	var problem client.ProblemError
//	if errors.As(err, &problem) && problem.Code() == "account_ownership_conflict" {
//	    // somebody has to take ownership first; retrying unchanged fails forever
//	}
//
// # AND NOTHING IS DELETED WHEN IT IS RETURNED
//
// The transaction refuses before its first write, so a 409 leaves the user, their
// accounts and their credentials exactly as they were. The conflict is decided by
// reads that stand in as the user and then in each account they own, all inside one
// transaction, so there is no window in which part of the deletion happened.
func (c *Client) DeleteCurrentUser(ctx context.Context) error {
	return callVoid(ctx, c, "deleteCurrentUser", func() (*http.Response, error) {
		return c.transport.DeleteCurrentUser(ctx)
	})
}

// RequestPasswordReset asks for a reset link. Corresponds to `POST /v1/password-resets`.
//
// **The response carries nothing about the address.** A registered address, an
// unregistered one and one inside the cooldown all return the same body, and the
// client must not attempt to tell them apart — an argument that this method exists
// to make, because a caller that branched on the response would be inventing an
// enumeration oracle in the product. The returned `Accepted` has one field with one
// value; treat a non-nil result as "asked", never as "sent".
func (c *Client) RequestPasswordReset(ctx context.Context, body generated.RequestPasswordResetJSONRequestBody) (*generated.Accepted, error) {
	var out generated.Accepted
	err := call(c, "requestPasswordReset", func() (*http.Response, error) {
		return c.transport.RequestPasswordReset(ctx, body)
	}, &out)
	return &out, err
}

// ConfirmPasswordReset spends a reset link. Corresponds to `POST /v1/password-resets/confirm`.
//
// **Every session and every live OIDC access token is revoked, and no session is
// returned.** A caller that was signed in before this call is signed out by it, so a
// client rendering a "password changed, stay signed in" transition is promising
// something this service does not do — sign in again with the new password.
//
// The token in `body` is a live credential until it is spent. It is passed through
// and not logged, redacted or retained by this client; the generated
// `ConfirmPasswordResetRequest` has no redacting `String()`, so a caller printing it
// whole is printing a credential that was valid a moment ago.
func (c *Client) ConfirmPasswordReset(ctx context.Context, body generated.ConfirmPasswordResetJSONRequestBody) error {
	return callVoid(ctx, c, "confirmPasswordReset", func() (*http.Response, error) {
		return c.transport.ConfirmPasswordReset(ctx, body)
	})
}

// RequestEmailVerification asks for a link proving the account's own address.
// Corresponds to `POST /v1/email-verifications`.
//
// Registration does not send one, so a product that wants an address proved calls
// this after `RegisterUser`. Same constant response as every other request route;
// same rule — a non-nil result means "asked", not "sent".
//
// **IT ANSWERED 409 FOR AN ALREADY-PROVED ADDRESS UNTIL 2026-10-02, and this method
// has no conflict case to hand a caller.** That 409 was an account-enumeration oracle
// on a route that requires no credential: `security` on this operation is `[]`, so
// posting a list of addresses and reading the statuses back was a list of verified
// accounts. A caller that needs to know whether an address is already proved must ask
// `GetEmailVerification`, which requires a session and answers for the caller alone.
// `ConflictError` is still returned by this client for the routes where a 409 is the
// honest answer — registering a taken address, and starting an email change to one.
func (c *Client) RequestEmailVerification(ctx context.Context, body generated.RequestEmailVerificationJSONRequestBody) (*generated.Accepted, error) {
	var out generated.Accepted
	err := call(c, "requestEmailVerification", func() (*http.Response, error) {
		return c.transport.RequestEmailVerification(ctx, body)
	}, &out)
	return &out, err
}

// ConfirmEmailVerification spends a verification link. Corresponds to `POST /v1/email-verifications/confirm`.
//
// **Nothing is revoked and nothing is minted.** A verification is not a credential,
// it is a fact about an address — so a caller must not sign anybody out here, and
// must not expect a session in the response.
func (c *Client) ConfirmEmailVerification(ctx context.Context, body generated.ConfirmEmailVerificationJSONRequestBody) error {
	return callVoid(ctx, c, "confirmEmailVerification", func() (*http.Response, error) {
		return c.transport.ConfirmEmailVerification(ctx, body)
	})
}

// GetEmailVerificationStatus reports whether the caller's own address is proved.
// Corresponds to `GET /v1/email-verification`.
//
// A separate method rather than a field on `GetCurrentUser`, because `generated.User`
// is asserted field-by-field to be exactly an id and an email. `EmailVerifiedAt` is
// absent when the address was never verified, which is a different state from a
// verified address that has since been changed — and `EmailVerified` alone cannot
// tell those two apart.
func (c *Client) GetEmailVerificationStatus(ctx context.Context) (*generated.VerificationStatus, error) {
	var out generated.VerificationStatus
	err := call(c, "getEmailVerificationStatus", func() (*http.Response, error) {
		return c.transport.GetEmailVerificationStatus(ctx)
	}, &out)
	return &out, err
}

// RequestEmailChange starts a move to a new address. Corresponds to
// `POST /v1/email-changes`.
//
// **Nothing has moved yet, and this is not a three-request transaction the client may
// abandon halfway without consequence.** The first link goes to the address the
// account has now; only when it is redeemed is a second one minted for the new
// address. A caller that starts a change and never finishes it leaves a message in
// the user's current inbox saying their address is being changed, which is the only
// warning they get.
func (c *Client) RequestEmailChange(ctx context.Context, body generated.RequestEmailChangeJSONRequestBody) (*generated.EmailChange, error) {
	var out generated.EmailChange
	err := call(c, "requestEmailChange", func() (*http.Response, error) {
		return c.transport.RequestEmailChange(ctx, body)
	}, &out)
	return &out, err
}

// ConfirmEmailChangeCurrentAddress proves control of the current address. Corresponds
// to `POST /v1/email-changes/current-address`.
//
// **The `Accepted` response says nothing about where the second link went, and this
// client must not guess.** The caller already knows the address they typed, so naming
// the destination here would tell a hijacked session — which can reach this route
// with a token it does not have — something it does not already know.
func (c *Client) ConfirmEmailChangeCurrentAddress(ctx context.Context, body generated.ConfirmEmailChangeCurrentAddressJSONRequestBody) (*generated.Accepted, error) {
	var out generated.Accepted
	err := call(c, "confirmEmailChangeCurrentAddress", func() (*http.Response, error) {
		return c.transport.ConfirmEmailChangeCurrentAddress(ctx, body)
	}, &out)
	return &out, err
}

// ConfirmEmailChangeNewAddress completes a move to a new address. Corresponds to
// `POST /v1/email-changes/new-address`.
//
// **Every session and every live OIDC access token is revoked, and the address is now
// unverified.** `out.EmailVerified` is a `*bool` and this call always leaves it
// present and false: clicking a link proves you can read an inbox, not that the new
// address belongs to the account. A client that renders "your address is verified"
// from this response is wrong; it should prompt for
// `RequestEmailVerification`, which now targets the new address.
func (c *Client) ConfirmEmailChangeNewAddress(ctx context.Context, body generated.ConfirmEmailChangeNewAddressJSONRequestBody) (*generated.EmailChange, error) {
	var out generated.EmailChange
	err := call(c, "confirmEmailChangeNewAddress", func() (*http.Response, error) {
		return c.transport.ConfirmEmailChangeNewAddress(ctx, body)
	}, &out)
	return &out, err
}

// CreateAccount provisions an account and makes the caller its owner.
// Corresponds to `POST /v1/accounts`.
//
// **The caller has to hold a session, not an API token**, and the service answers
// 403 to one — this operation, `ListAccounts`, `AcceptInvitation` and
// `ClaimAgent` are the four on this surface that refuse a token, because each
// answers a question about the caller's whole set of accounts and a token is
// bound to one of them. A caller building an onboarding flow therefore needs a
// session for this step even when every step after it is done with a token.
//
// `body.Name` is the only field: the owner is the caller and the slug is derived,
// so there is nothing a caller can send that puts an account in somebody else's
// hands. A **409** means the derived slug is taken, and the detail says how it is
// derived, so pick another name rather than retrying with the same one.
func (c *Client) CreateAccount(ctx context.Context, body generated.CreateAccountJSONRequestBody) (*generated.Account, error) {
	var out generated.Account
	err := call(c, "createAccount", func() (*http.Response, error) {
		return c.transport.CreateAccount(ctx, body)
	}, &out)
	return &out, err
}

// ListAccounts lists the accounts the presented session's user belongs to.
// Corresponds to `GET /v1/accounts`.
//
// Session only, same as `CreateAccount`. Each entry's `Role` is the caller's role
// **in that account**, so one user is an owner of one row and a member of
// another; a client that renders one `role` for the whole page is reading a
// thing this service does not have. An account with none is an empty slice and
// not `null`.
func (c *Client) ListAccounts(ctx context.Context) ([]generated.AccountSummary, error) {
	var out []generated.AccountSummary
	err := call(c, "listAccounts", func() (*http.Response, error) {
		return c.transport.ListAccounts(ctx)
	}, &out)
	return out, err
}

// GetAccount reads one account and its members. Corresponds to
// `GET /v1/accounts/{account_id}`.
//
// `out.Role` is the CALLER's role in this account, and `out.Members` is the same
// array `ListMembers` returns — the document puts it on both so a client that
// already holds the account does not re-read it for a member panel.
//
// **A non-member gets 404, never 403**, and so does an account that does not
// exist: the two are deliberately the same answer, because a 403 would confirm
// that a guessed account id is real. A client that renders "forbidden" here has
// read a 404 as a 403.
func (c *Client) GetAccount(ctx context.Context, accountId openapiTypes.UUID) (*generated.Account, error) {
	var out generated.Account
	err := call(c, "getAccount", func() (*http.Response, error) {
		return c.transport.GetAccount(ctx, accountId)
	}, &out)
	return &out, err
}

// RenameAccount changes an account's name. Corresponds to
// `PATCH /v1/accounts/{account_id}`.
//
// **The returned `Slug` is the account's ORIGINAL handle and does not change.** A
// slug goes into logs, into invitation emails and into a future hostname, and one
// that moved on a rename would break every link already sent — so the response
// repeats the old value and a client must not derive an expected slug from the
// name it just sent. Admin only, and `accounts:write` for a token.
func (c *Client) RenameAccount(ctx context.Context, accountId openapiTypes.UUID, body generated.RenameAccountJSONRequestBody) (*generated.Account, error) {
	var out generated.Account
	err := call(c, "renameAccount", func() (*http.Response, error) {
		return c.transport.RenameAccount(ctx, accountId, body)
	}, &out)
	return &out, err
}

// DeleteAccount removes an account and everything scoped by it. Corresponds to
// `DELETE /v1/accounts/{account_id}`.
//
// **Irreversible, and it is the only operation on this surface that takes
// `accounts:delete`.** Owner only; a token holding `accounts:write` is refused.
// There is no `confirm` field on this route — the URL names the one thing being
// destroyed — so a caller that wants a confirmation dialog draws one itself
// rather than expecting the service to ask.
func (c *Client) DeleteAccount(ctx context.Context, accountId openapiTypes.UUID) error {
	return callVoid(ctx, c, "deleteAccount", func() (*http.Response, error) {
		return c.transport.DeleteAccount(ctx, accountId)
	})
}

// ListApplications returns every application registered with this identity instance. Corresponds to `GET /v1/applications`.
func (c *Client) ListApplications(ctx context.Context) ([]generated.Application, error) {
	var out []generated.Application
	err := call(c, "listApplications", func() (*http.Response, error) {
		return c.transport.ListApplications(ctx)
	}, &out)
	return out, err
}

// CreateApplication registers a new application. Corresponds to `POST /v1/applications`. Platform-staff only.
func (c *Client) CreateApplication(ctx context.Context) (*generated.Application, error) {
	var out generated.Application
	err := call(c, "createApplication", func() (*http.Response, error) {
		return c.transport.CreateApplication(ctx)
	}, &out)
	return &out, err
}

// GetApplication reads one application by key. Corresponds to `GET /v1/applications/{key}`.
func (c *Client) GetApplication(ctx context.Context, key string) (*generated.Application, error) {
	var out generated.Application
	err := call(c, "getApplication", func() (*http.Response, error) {
		return c.transport.GetApplication(ctx, key)
	}, &out)
	return &out, err
}

// UpdateApplication updates an application. Corresponds to `PATCH /v1/applications/{key}`. Platform-staff only.
func (c *Client) UpdateApplication(ctx context.Context, key string) (*generated.Application, error) {
	var out generated.Application
	err := call(c, "updateApplication", func() (*http.Response, error) {
		return c.transport.UpdateApplication(ctx, key)
	}, &out)
	return &out, err
}

// DeleteApplication removes an application. Corresponds to `DELETE /v1/applications/{key}`. Platform-staff only.
func (c *Client) DeleteApplication(ctx context.Context, key string) error {
	return callVoid(ctx, c, "deleteApplication", func() (*http.Response, error) {
		return c.transport.DeleteApplication(ctx, key)
	})
}

// ListMembers lists an account's memberships. Corresponds to
// `GET /v1/accounts/{account_id}/members`.
//
// `out.Role` is the caller's own role, on the wrapper rather than inside the
// array, so a client rendering the panel knows what to offer without scanning the
// list for itself. Every entry names the `user_id` that `ChangeMemberRole` and
// `RemoveMember` need — an entry without one is a membership nothing can be acted
// on, and this client does not paper over that by inventing an id.
func (c *Client) ListMembers(ctx context.Context, accountId openapiTypes.UUID) (*generated.MemberList, error) {
	var out generated.MemberList
	err := call(c, "listMembers", func() (*http.Response, error) {
		return c.transport.ListMembers(ctx, accountId)
	}, &out)
	return &out, err
}

// InviteMember creates a pending membership. Corresponds to
// `POST /v1/accounts/{account_id}/invitations`.
//
// **`out.Token` is the only copy of the redemption token that will ever exist.** It
// is not stored, only a SHA-256 of it is, and no operation re-reads one — so a
// caller that drops it invites again rather than looking for a way to fetch it.
// The generated `IssuedInvitation` carries `Token` and has no redacting
// `String()`, so this is a value that must not be logged; see
// `TestTheGeneratedSecretBearingTypesAreSafeToPrint`.
//
// **Nothing is mailed.** Until invitation mail is handed to the courier service,
// this token IS the delivery mechanism and a caller that sends it itself owns the
// whole invitation. `role` is `member` or `admin`: `owner` is a 422, and so is an
// admin inviting an `admin`.
func (c *Client) InviteMember(ctx context.Context, accountId openapiTypes.UUID, body generated.InviteMemberJSONRequestBody) (*generated.IssuedInvitation, error) {
	var out generated.IssuedInvitation
	err := call(c, "inviteMember", func() (*http.Response, error) {
		return c.transport.InviteMember(ctx, accountId, body)
	}, &out)
	return &out, err
}

// ChangeMemberRole moves one membership to a new role. Corresponds to
// `PATCH /v1/accounts/{account_id}/members/{user_id}`.
//
// **Owner only** — an admin and a member never reach it. The 422s here are about
// the target rather than the caller, and a caller must not read one as "your role
// is too low": `last_owner` means the change would leave the account with no
// owner, or that the caller is the only owner demoting themselves, and both are
// answered by granting a second owner rather than by retrying.
//
// Removing somebody is `RemoveMember`, not a change to a lower role: a membership
// that should not exist should be deleted, so that withdrawing the credentials the
// person held is part of the same request.
func (c *Client) ChangeMemberRole(ctx context.Context, accountId, userId openapiTypes.UUID, body generated.ChangeMemberRoleJSONRequestBody) (*generated.Membership, error) {
	var out generated.Membership
	err := call(c, "changeMemberRole", func() (*http.Response, error) {
		return c.transport.ChangeMemberRole(ctx, accountId, userId, body)
	}, &out)
	return &out, err
}

// RemoveMember deletes one membership. Corresponds to
// `DELETE /v1/accounts/{account_id}/members/{user_id}`.
//
// **It also stops the credentials that membership justified**, on the removed
// user's next request, and a re-invitation does not bring them back. An OIDC
// access token is the exception: a JWT is verifiable until its `exp`, so one this
// user obtained through a product keeps working for what is left of its lifetime
// and nothing here revokes it.
//
// A 204, so this returns no body. A 422 is `last_owner`; a 403 is an admin
// reaching for an owner's membership.
func (c *Client) RemoveMember(ctx context.Context, accountId, userId openapiTypes.UUID) error {
	return callVoid(ctx, c, "removeMember", func() (*http.Response, error) {
		return c.transport.RemoveMember(ctx, accountId, userId)
	})
}

// TransferAccountOwnership hands an account to a member who is already in it.
// Corresponds to `POST /v1/accounts/{account_id}/ownership-transfers`.
//
// **Owner only**, and that is not a formality: after this call the caller's
// authority over the account is whatever the new owner gives back. So read
// `out.Account.Role` rather than assuming it still says `owner` — after a
// transfer it is `admin`, and `out.PreviousOwner` is the same answer with the
// membership's own id on it.
//
// The new owner must already be a member. A 404 means they are not, and this
// call does NOT invite them: invite them with `InviteMember` first, where they
// can accept or decline. A transfer has no token and no way for the person it
// names to refuse, which is what makes it the wrong instrument for admission.
//
// The 422s are not the same refusal. `not_transferable` is about the account —
// personal, or one member — and `transfer_to_self` is about this request. Retrying
// answers neither; the first wants a different account and the second a different
// heir.
func (c *Client) TransferAccountOwnership(ctx context.Context, accountId openapiTypes.UUID, body generated.TransferAccountOwnershipJSONRequestBody) (*generated.OwnershipTransfer, error) {
	var out generated.OwnershipTransfer
	err := call(c, "transferAccountOwnership", func() (*http.Response, error) {
		return c.transport.TransferAccountOwnership(ctx, accountId, body)
	}, &out)
	return &out, err
}

// AcceptInvitation redeems an invitation token. Corresponds to
// `POST /v1/invitations/accept`.
//
// **The caller must already hold a session**, and this client does not mint one:
// the membership belongs to the caller, so an anonymous redemption would create a
// membership for nobody, and the route answers 401 rather than signing anybody in.
// Sign in, then redeem.
//
// The token is a credential for as long as it is live. The generated
// `AcceptInvitationRequest` has no redacting `String()`, so a caller printing
// `body` whole prints a value that is dead the moment this returns — and a 410
// means it is already dead, where asking for a new invitation is the only next
// step. A 404 is one answer for every token that is not live, and a caller must
// not attempt to tell a wrong one from an expired one.
func (c *Client) AcceptInvitation(ctx context.Context, body generated.AcceptInvitationJSONRequestBody) (*generated.Membership, error) {
	var out generated.Membership
	err := call(c, "acceptInvitation", func() (*http.Response, error) {
		return c.transport.AcceptInvitation(ctx, body)
	}, &out)
	return &out, err
}

// ClaimAgent redeems an agent's claim link. Corresponds to
// `POST /v1/accounts/{account_id}/agents/claim`.
//
// **The caller must already hold a session**, and `AcceptInvitation` above is
// the whole of the argument: a claim is a human binding a principal to an
// account they belong to, and a scoped api key is refused with 403 before the
// handler runs.
//
// The link is a credential for as long as it is live, and it is the only field
// the body carries — the account comes from the path and the human from the
// session. A 404 is one answer for a wrong token, an expired link, an
// already-claimed agent and an agent that never existed, and a caller must not
// attempt to tell those four apart.
//
// # The response carries a token, and that is the whole point
//
// Since W2-P2 the claim's 200 is `ClaimedAgent`: the principal and the bearer
// credential the claim minted for it, in one transaction. The mint is not a
// second request because an agent that is bound and holds no credential is a
// claim a human completed and an agent cannot use. `token.token` appears here
// and nowhere else, and a caller that loses it mints another on
// `POST /v1/agents/tokens`.
//
// **It is not an entitlement.** The claim grants a binding and a credential and
// nothing else; the entitlement grant on a claim is conductor's (W2-P3), and D4
// keeps an agent from granting itself one.
func (c *Client) ClaimAgent(ctx context.Context, accountId openapiTypes.UUID, body generated.ClaimAgentJSONRequestBody) (*generated.ClaimedAgent, error) {
	var out generated.ClaimedAgent
	err := call(c, "claimAgent", func() (*http.Response, error) {
		return c.transport.ClaimAgent(ctx, accountId, body)
	}, &out)
	return &out, err
}

// GetAgentClaimPreview reads the claim screen's first frame. Corresponds to
// `GET /v1/agents/claim/{token}`.
//
// **Anonymous.** The claim link in the path is the credential — 256 bits of
// `anywaye_` entropy whose SHA-256 is the only part stored — so no Authorization
// header goes out, exactly as an invitation redemption sends none. A human has
// to be told whose agent it is before they have signed in, and there is no
// other bearer value in the request to identify them with.
//
// A 404 is one answer for a wrong token, an expired link, an already-claimed
// agent and an agent that never existed, and a caller must not attempt to tell
// those four apart. That is the same collapse the claim makes, and it is what
// makes the preview safe to mount anonymously.
//
// # It is a preview, and the naming says so
//
// The response carries the principal's name, its registration instant, its own
// device document and when its link stops working. It carries no credential and
// grants nothing: the wrapper's caller cannot claim through this any more than
// the route can, and a caller that wants to bind an agent calls `ClaimAgent`.
func (c *Client) GetAgentClaimPreview(ctx context.Context, token string) (*generated.AgentClaimPreview, error) {
	encoded := url.PathEscape(token)
	var out generated.AgentClaimPreview
	err := call(c, "getAgentClaimPreview", func() (*http.Response, error) {
		return c.transport.GetAgentClaimPreview(ctx, encoded)
	}, &out)
	return &out, err
}

// GetAgentHome answers who the presented agent credential is. Corresponds to
// `GET /v1/agents/home`, and is the `caf agent whoami` read.
//
// # The credential kind is the caller's business, and this route is strict about it
//
// It needs the AGENT's own bearer token, attached by newTransport like every
// other agent route. A session — the credential kind the human surface uses — is
// refused with 401 here rather than resolved somewhere else, and a caller that
// presents one has a login problem rather than an authority problem.
//
// # An unclaimed agent is entitled to the answer
//
// The route is gated on the credential resolving and NOT on the principal being
// claimed, so an agent that registered itself gets a 200 with `claimed: false`.
// That is the point: `caf agent whoami` is how an agent finds out whether
// anybody has claimed it. Gating it the other way would answer "you are not
// claimed" by refusing to say who is asking.
func (c *Client) GetAgentHome(ctx context.Context) (*generated.AgentHome, error) {
	var out generated.AgentHome
	err := call(c, "getAgentHome", func() (*http.Response, error) {
		return c.transport.GetAgentHome(ctx)
	}, &out)
	return &out, err
}

// ServicePrincipal is an account-owned machine identity as the API renders it.
type ServicePrincipal struct {
	ID        string     `json:"id"`
	ClientID  string     `json:"client_id"`
	Name      string     `json:"name"`
	Scopes    []string   `json:"scopes"`
	Audiences []string   `json:"audiences"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// CreatedServicePrincipal carries a one-time client secret. Never log it whole.
type CreatedServicePrincipal struct {
	ServicePrincipal
	ClientSecret string `json:"client_secret"`
}

func (c *Client) CreateServicePrincipal(ctx context.Context, accountId openapiTypes.UUID, body generated.CreateServicePrincipalJSONRequestBody) (*CreatedServicePrincipal, error) {
	var out CreatedServicePrincipal
	err := call(c, "createServicePrincipal", func() (*http.Response, error) {
		return c.transport.CreateServicePrincipal(ctx, accountId, body)
	}, &out)
	return &out, err
}

func (c *Client) ListServicePrincipals(ctx context.Context, accountId openapiTypes.UUID) ([]ServicePrincipal, error) {
	var out []ServicePrincipal
	err := call(c, "listServicePrincipals", func() (*http.Response, error) {
		return c.transport.ListServicePrincipals(ctx, accountId)
	}, &out)
	return out, err
}

func (c *Client) GetServicePrincipal(ctx context.Context, accountId, servicePrincipalId openapiTypes.UUID) (*ServicePrincipal, error) {
	var out ServicePrincipal
	err := call(c, "getServicePrincipal", func() (*http.Response, error) {
		return c.transport.GetServicePrincipal(ctx, accountId, servicePrincipalId)
	}, &out)
	return &out, err
}

func (c *Client) RevokeServicePrincipal(ctx context.Context, accountId, servicePrincipalId openapiTypes.UUID, body generated.RevokeServicePrincipalJSONRequestBody) (*ServicePrincipal, error) {
	var out ServicePrincipal
	err := call(c, "revokeServicePrincipal", func() (*http.Response, error) {
		return c.transport.RevokeServicePrincipal(ctx, accountId, servicePrincipalId, body)
	}, &out)
	return &out, err
}

func (c *Client) RotateServicePrincipalSecret(ctx context.Context, accountId, servicePrincipalId openapiTypes.UUID) (*CreatedServicePrincipal, error) {
	var out CreatedServicePrincipal
	err := call(c, "rotateServicePrincipalSecret", func() (*http.Response, error) {
		return c.transport.RotateServicePrincipalSecret(ctx, accountId, servicePrincipalId)
	}, &out)
	return &out, err
}

// RegisterOIDCClient registers a relying party. Corresponds to
// `POST /v1/accounts/{account_id}/oidc-clients`.
//
// The response carries `client_secret` once and unrecoverably. The generated type
// has no redacting `String()`, so `TestTheGeneratedSecretBearingTypesAreSafeToPrint`
// is what stops a caller logging this value whole.
func (c *Client) RegisterOIDCClient(ctx context.Context, accountId openapiTypes.UUID, body generated.RegisterOIDCClientRequest) (*generated.RegisteredOIDCClient, error) {
	var out generated.RegisteredOIDCClient
	err := call(c, "registerOIDCClient", func() (*http.Response, error) {
		return c.transport.RegisterOIDCClient(ctx, accountId, body)
	}, &out)
	return &out, err
}

// ListOIDCClients lists an account's registrations. Corresponds to
// `GET /v1/accounts/{account_id}/oidc-clients`.
func (c *Client) ListOIDCClients(ctx context.Context, accountId openapiTypes.UUID) ([]generated.OIDCClient, error) {
	var out []generated.OIDCClient
	err := call(c, "listOIDCClients", func() (*http.Response, error) {
		return c.transport.ListOIDCClients(ctx, accountId)
	}, &out)
	return out, err
}

// GetOIDCClient reads one registration. Corresponds to
// `GET /v1/accounts/{account_id}/oidc-clients/{client_id}`.
func (c *Client) GetOIDCClient(ctx context.Context, accountId, clientId openapiTypes.UUID) (*generated.OIDCClient, error) {
	var out generated.OIDCClient
	err := call(c, "getOIDCClient", func() (*http.Response, error) {
		return c.transport.GetOIDCClient(ctx, accountId, clientId)
	}, &out)
	return &out, err
}

// RevokeOIDCClient revokes a registration. Corresponds to
// `DELETE /v1/accounts/{account_id}/oidc-clients/{client_id}`.
func (c *Client) RevokeOIDCClient(ctx context.Context, accountId, clientId openapiTypes.UUID) error {
	return callVoid(ctx, c, "revokeOIDCClient", func() (*http.Response, error) {
		return c.transport.RevokeOIDCClient(ctx, accountId, clientId)
	})
}

// MintAPIKey mints a scoped API token. Corresponds to
// `POST /v1/accounts/{account_id}/api-keys`.
//
// **The response is the only place the plaintext token will ever exist.** It is not
// stored, only a SHA-256 of it is, and there is no endpoint that re-reads one — so a
// caller who loses this value mints another. The document makes the same point about
// the `anywaye_` prefix being a feature: a secret that reaches a CI log is recognized
// as a anywaye credential by its first seven characters.
//
// The generated `IssuedAPIKey` carries `Token` and has no redacting `String()`, so
// this is the single most loggable value in the package. See
// `TestTheGeneratedSecretBearingTypesAreSafeToPrint`.
func (c *Client) MintAPIKey(ctx context.Context, accountId openapiTypes.UUID, body generated.MintAPIKeyRequest) (*generated.IssuedAPIKey, error) {
	var out generated.IssuedAPIKey
	err := call(c, "mintAPIKey", func() (*http.Response, error) {
		return c.transport.MintAPIKey(ctx, accountId, body)
	}, &out)
	return &out, err
}

// MintSessionLink mints a delegated session link for a subject. Corresponds to
// `POST /v1/session-links`.
//
// **The caller owns delivery and landing.** This service writes the row and hands
// back the plaintext; it does not mail it, and the request carries no redirect, no
// landing URL and no project. A link that escapes into a chat log, a support ticket or
// a shared browser history is dead in ten minutes, which is the whole of the window's
// argument, and that bound is a **422 above an hour rather than a clamp**: a caller
// that asked for a day and got an hour has been told a lie about how long a credential
// it is about to hand somebody else stays live.
//
// **`Token` is the single most loggable value in this package**, for the reason
// `MintAPIKey` gives: the generated type carries it with no redacting `String()`, it is
// never stored in the clear, and it is redeemed exactly once. See
// `TestTheGeneratedSecretBearingTypesAreSafeToPrint`.
func (c *Client) MintSessionLink(ctx context.Context, body generated.MintSessionLinkRequest) (*generated.SessionLink, error) {
	var out generated.SessionLink
	err := call(c, "mintSessionLink", func() (*http.Response, error) {
		return c.transport.MintSessionLink(ctx, body)
	}, &out)
	return &out, err
}

// RedeemSessionLink exchanges a delegated link for a browser session. Corresponds to
// `POST /v1/session-links/redeem`.
//
// **THE LINK IS THE CREDENTIAL, so this method presents nothing else** — no
// `Authorization` header, no cookie, and deliberately no `Idempotency-Key`. The
// operation is single-use by construction: a second presentation of the same token
// is a `404`, and the one that loses the race is not retryable because there is no
// second answer to retry for. An idempotency key here would cache a **session**, and
// a cached session is a credential handed out twice.
//
// **The caller owns landing.** There is no `redirect`, no `return_to` and no address
// to send the browser back to, because the caller that minted the link already knows
// where its own front end is and this service has nothing to allow-list. A `422`
// naming an unknown field is what a client gets if it sends one anyway.
//
// The 200 body is `generated.Session` — **the same type `CreateSession` returns**,
// because the route answers byte-for-byte what a correct password produces. A caller
// holding a session from either route handles one type, and that is the point of the
// route rather than a coincidence of the document.
func (c *Client) RedeemSessionLink(ctx context.Context, body generated.RedeemSessionLinkRequest) (*generated.Session, error) {
	var out generated.Session
	err := call(c, "redeemSessionLink", func() (*http.Response, error) {
		return c.transport.RedeemSessionLink(ctx, body)
	}, &out)
	return &out, err
}

// ConfirmSocialLink spends the emailed proof and signs the reader in. Corresponds
// to `POST /v1/social-link/confirm`.
//
// **The proof is the credential, so this method presents nothing else** — no
// `Authorization` header, no cookie and no password. Its 200 body is
// `generated.Session`, the same type `CreateSession` returns, because a confirmed
// email link mints exactly the session a correct password would. The caller that
// clicked the link adopts the 200 session; a 404 means the proof was unknown,
// spent, expired or bound to a different address or identity, and one answer
// covers all of them.
func (c *Client) ConfirmSocialLink(ctx context.Context, body generated.ConfirmSocialLinkRequest) (*generated.Session, error) {
	var out generated.Session
	err := call(c, "confirmSocialLink", func() (*http.Response, error) {
		return c.transport.ConfirmSocialLink(ctx, body)
	}, &out)
	return &out, err
}

// ListAPIKeys lists an account's tokens. Corresponds to
// `GET /v1/accounts/{account_id}/api-keys`.
//
// Returns `[]generated.APIKey`, which is the type with NO `token` field — the
// document nests `IssuedAPIKey` around it for exactly this reason, so a list handler
// cannot reach a secret even by accident. That the type system enforces it is worth
// one comment, because it is the strongest guarantee in this document.
func (c *Client) ListAPIKeys(ctx context.Context, accountId openapiTypes.UUID) ([]generated.APIKey, error) {
	var out []generated.APIKey
	err := call(c, "listAPIKeys", func() (*http.Response, error) {
		return c.transport.ListAPIKeys(ctx, accountId)
	}, &out)
	return out, err
}

// RevokeAPIKey revokes a token. Corresponds to
// `DELETE /v1/accounts/{account_id}/api-keys/{key_id}`.
//
// The body is optional in the strongest sense — a DELETE with no body is a revoke —
// so this takes no body. A caller that wants to record a reason marshals the request
// through `Transport`, which is the documented cost of that hatch.
func (c *Client) RevokeAPIKey(ctx context.Context, accountId, keyId openapiTypes.UUID) error {
	return callVoid(ctx, c, "revokeAPIKey", func() (*http.Response, error) {
		return c.transport.RevokeAPIKey(ctx, accountId, keyId, generated.RevokeAPIKeyJSONRequestBody{})
	})
}

// IntrospectAPIKey resolves a presented API token to its claims. Corresponds to
// `POST /v1/introspections`.
//
// The body carries the CREDENTIAL, not an id — an id would be an enumeration oracle
// over somebody else's credentials. So this method's argument is a secret, it is
// never redacted on its way out, and it must never be logged by a caller. The
// response for a token that cannot be used is `{"active": false}` and nothing else,
// which `IntrospectionResponse.Active` reports without the caller having to
// distinguish four different refusals.
func (c *Client) IntrospectAPIKey(ctx context.Context, body generated.IntrospectRequest) (*generated.IntrospectionResponse, error) {
	var out generated.IntrospectionResponse
	err := call(c, "introspectAPIKey", func() (*http.Response, error) {
		return c.transport.IntrospectAPIKey(ctx, body)
	}, &out)
	return &out, err
}

// ListAccountAuditLog reads one page of an account's admin audit trail. Corresponds to
// `GET /v1/accounts/{account_id}/admin/audit-log`.
//
// The trail is append-only in the DATABASE, so this is a read of a record nothing can
// edit — which is the reason an audit log is worth keeping and the reason a caller
// cannot ask for a correction. `Next` is an opaque cursor to pass back as `Before`;
// empty means the page is the last one.
func (c *Client) ListAccountAuditLog(ctx context.Context, accountId openapiTypes.UUID, params *generated.ListAccountAuditLogParams) (*generated.AuditLogPage, error) {
	var out generated.AuditLogPage
	err := call(c, "listAccountAuditLog", func() (*http.Response, error) {
		return c.transport.ListAccountAuditLog(ctx, accountId, params)
	}, &out)
	return &out, err
}

// DisableUser turns a person's account off. Corresponds to
// `POST /v1/users/{user_id}/disable`.
//
// **This is the widest capability in the document and the credential is not
// obtainable through this client.** It needs a scoped api key holding
// `users:disable`, and `MintAPIKey` will refuse that scope: the credential names no
// account, so one minted for a tenant would reach every user on the deployment. It
// is provisioned for the deployment instead.
//
// The `userId` is a PERSON rather than a member of an account, which is why there is
// no `accountId` here and why no role in any account authorizes it. **A `204` is a
// promise about somebody else's sessions**: every session the account held is deleted
// in the same transaction that stamps the column, and the owner signs in again if and
// when it is re-enabled. There is no body to inspect and no `confirm` to send — the
// path names the one thing being changed.
func (c *Client) DisableUser(ctx context.Context, userId openapiTypes.UUID) error {
	return callVoid(ctx, c, "disableUser", func() (*http.Response, error) {
		return c.transport.DisableUser(ctx, userId)
	})
}

// EnableUser lifts a disable. Corresponds to `POST /v1/users/{user_id}/enable`.
//
// **It restores the column and NOTHING ELSE.** The sessions the disable ended are
// gone and do not come back; the owner signs in again like anybody else. A caller
// reading "enable" as the inverse of everything the disable did would be wrong about
// the credential half of it.
func (c *Client) EnableUser(ctx context.Context, userId openapiTypes.UUID) error {
	return callVoid(ctx, c, "enableUser", func() (*http.Response, error) {
		return c.transport.EnableUser(ctx, userId)
	})
}

// GetOperatorMe reports the signed-in staff user's own operator status.
// Corresponds to `GET /v1/operator/me`.
//
// **A session credential, not a token one.** This is the human surface
// (DECISIONS.md D17): it answers the caller's own status to a staff session,
// and 403 to everybody else — a scoped api key, or a session whose user is not
// staff — so a pipeline holding a token has no business calling it. `staff` is
// always true on a 200; the 403 IS the status for everybody else.
func (c *Client) GetOperatorMe(ctx context.Context) (*generated.OperatorMe, error) {
	var out generated.OperatorMe
	err := call(c, "getOperatorMe", func() (*http.Response, error) {
		return c.transport.GetOperatorMe(ctx)
	}, &out)
	return &out, err
}

// SearchOperatorUsers searches the bounded staff directory. Corresponds to
// `GET /v1/operator/users`.
//
// The query is required and must be at least two characters after trimming;
// the page size defaults to 25 and is refused over 50. Each entry is the
// minimal projection — id, email, display name when set, disabled state,
// creation time — and carries no credential material.
func (c *Client) SearchOperatorUsers(ctx context.Context, params *generated.SearchOperatorUsersParams) (*generated.StaffDirectory, error) {
	var out generated.StaffDirectory
	err := call(c, "searchOperatorUsers", func() (*http.Response, error) {
		return c.transport.SearchOperatorUsers(ctx, params)
	}, &out)
	return &out, err
}

// GetOperatorSummary reports the staff directory's aggregate counts. Corresponds
// to `GET /v1/operator/summary`.
func (c *Client) GetOperatorSummary(ctx context.Context) (*generated.OperatorSummary, error) {
	var out generated.OperatorSummary
	err := call(c, "getOperatorSummary", func() (*http.Response, error) {
		return c.transport.GetOperatorSummary(ctx)
	}, &out)
	return &out, err
}

// SearchOperatorAccounts searches the bounded account directory. Corresponds
// to `GET /v1/operator/accounts`.
func (c *Client) SearchOperatorAccounts(ctx context.Context, params *generated.SearchOperatorAccountsParams) (*generated.OperatorAccountList, error) {
	var out generated.OperatorAccountList
	err := call(c, "searchOperatorAccounts", func() (*http.Response, error) {
		return c.transport.SearchOperatorAccounts(ctx, params)
	}, &out)
	return &out, err
}

// StaffDisableUser turns a person's account off from a staff session.
// Corresponds to `POST /v1/operator/users/{user_id}/disable`.
//
// The same transaction as `DisableUser` — sessions ended, access tokens
// revoked, column stamped, audit row written — with the signed-in staff user
// as the recorded actor rather than an api key. A machine client must use
// `DisableUser` instead: a token is refused here.
func (c *Client) StaffDisableUser(ctx context.Context, userId openapiTypes.UUID) error {
	return callVoid(ctx, c, "staffDisableUser", func() (*http.Response, error) {
		return c.transport.StaffDisableUser(ctx, userId)
	})
}

// StaffEnableUser lifts a disable from a staff session. Corresponds to
// `POST /v1/operator/users/{user_id}/enable`.
//
// **It restores the column and NOTHING ELSE**, on `EnableUser`'s contract: the
// sessions the disable ended are gone and the owner signs in again. A machine
// client must use `EnableUser` instead: a token is refused here.
func (c *Client) StaffEnableUser(ctx context.Context, userId openapiTypes.UUID) error {
	return callVoid(ctx, c, "staffEnableUser", func() (*http.Response, error) {
		return c.transport.StaffEnableUser(ctx, userId)
	})
}

// RevokeAccountInvitation withdraws one pending invitation. Corresponds to
// `DELETE /v1/accounts/{account_id}/admin/invitations/{invitation_id}`.
//
// A 204, so this returns no body: the invitation's address is freed to be invited
// again, and the audit record naming the credential that did it exists in the same
// transaction. An invitation that was already revoked, already accepted, or belongs
// to another account is a 404 — this operation cannot report on somebody else's row.
func (c *Client) RevokeAccountInvitation(ctx context.Context, accountId, invitationId openapiTypes.UUID) error {
	return callVoid(ctx, c, "revokeAccountInvitation", func() (*http.Response, error) {
		return c.transport.RevokeAccountInvitation(ctx, accountId, invitationId)
	})
}

// RevokeAccountInvitations withdraws up to 50 pending invitations in one transaction.
// Corresponds to `POST /v1/accounts/{account_id}/admin/invitation-revocations`.
//
// **The two counts in the result differ, and both are returned.** `Requested` is how
// many ids the body named after de-duplication; `Revoked` is how many rows the
// database actually changed. Ids that were already revoked, already accepted, or
// belong to another account are not an error — they change nothing and are not
// counted — so a caller that reports `Requested` as done has reported a lie.
func (c *Client) RevokeAccountInvitations(ctx context.Context, accountId openapiTypes.UUID, body generated.BulkInvitationRevocation) (*generated.BulkRevocationResult, error) {
	var out generated.BulkRevocationResult
	err := call(c, "revokeAccountInvitations", func() (*http.Response, error) {
		return c.transport.RevokeAccountInvitations(ctx, accountId, body)
	}, &out)
	return &out, err
}

// StartSocialLogin returns the URL a browser must be sent to.
// Corresponds to `GET /v1/auth/oauth/{provider}`.
//
// **THIS IS NOT A CALL A MACHINE CLIENT MAKES, and the wrapper says so rather than
// leaving it to be discovered.** The route answers a 302 with a `Location` and no
// body, and the round trip it starts is finished by a *browser* arriving at
// `CompleteSocialLogin` holding nothing but the `__Host-oauth-state` cookie this
// service just set. What comes back here is the provider's address and that
// cookie's name — which is useful for rendering a "Continue with Google" link and
// for nothing else.
//
// The credential this client attaches to every request goes out with it, because
// `newTransport` attaches it in one place rather than per call site. The route is
// `security: []` and ignores it; a caller who wants the request not to carry an
// `Authorization` header at all needs a transport of its own, and that is a
// deliberate gap rather than an oversight — this surface is a browser's.
//
// An unresolvable provider name is a 404, and it is the SAME 404 as a name this
// deployment has no credentials for, so nothing here distinguishes them and nothing
// in this method's error does either.
func (c *Client) StartSocialLogin(ctx context.Context, provider generated.StartSocialLoginParamsProvider) (string, error) {
	return c.startSocialLogin(ctx, provider, nil)
}

// StartSocialLoginForProject is the same START redirect with a project alias on
// the query string. It exists as a sibling rather than a changed signature so
// an app that still names a project keeps the exact request it made before
// application became the contract parameter. The callback never reads this
// value: it is sealed into the state cookie at the service, which is the only
// place the round trip is decided.
func (c *Client) StartSocialLoginForProject(ctx context.Context, provider generated.StartSocialLoginParamsProvider, project string) (string, error) {
	return c.startSocialLogin(ctx, provider, &generated.StartSocialLoginParams{Project: &project})
}

func (c *Client) startSocialLogin(ctx context.Context, provider generated.StartSocialLoginParamsProvider, params *generated.StartSocialLoginParams) (string, error) {
	res, err := c.transport.StartSocialLogin(ctx, provider, params)
	if err != nil {
		return "", c.transportError("startSocialLogin", err)
	}
	defer closeBody(res)

	if res.StatusCode >= 300 && res.StatusCode < 400 {
		location := res.Header.Get("Location")
		if location == "" {
			return "", &CallError{
				Operation: "startSocialLogin", Status: res.StatusCode, redactor: c.redactor,
				message: "the response carried no Location header, so there is nowhere to send " +
					"the browser. The document promises a 302 with a Location and this answer is " +
					"not one.",
			}
		}
		return location, nil
	}

	body, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if readErr != nil {
		return "", &CallError{
			Operation: "startSocialLogin", Status: res.StatusCode, redactor: c.redactor,
			message: c.redactor.String("the response body could not be read: " + readErr.Error()),
		}
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return "", ProblemFrom("startSocialLogin", res.StatusCode, res.Header.Get("Content-Type"),
			res.Header.Get(RetryAfterHeader), body, c.redactor)
	}

	return "", &CallError{
		Operation: "startSocialLogin", Status: res.StatusCode, redactor: c.redactor,
		message: "this operation answers a redirect, and the document promises no 2xx for " +
			"it. A 2xx here means something between this client and identity is not " +
			"identity, so there is no Location to report.",
	}
}

// CompleteSocialLogin finishes a social sign-in.
// Corresponds to `GET /v1/auth/oauth/{provider}/callback`.
//
// **Three success shapes and this method returns the two that are not the same
// thing**, which is why the signature is a pair rather than a generated struct:
//
//   - 200 with a `token` is a sign-in, and the caller now holds a session;
//   - 202 is an account with a second factor — no session exists, and the challenge
//     has to go to `POST /v1/session/mfa`. That is returned as an
//     `*MFARequiredError` carrying the challenge, so the caller handling it does so
//     with `errors.As` exactly as it does for `CreateSession`;
//   - 200 with a `linked_provider` and NO token is the **link** path: a provider
//     identity was attached to an account the caller was already signed in as, and
//     nothing was minted. `Linked` is true and `Session` is nil, which is the only
//     unambiguous reading available — the body has no `token` field at all, so a
//     client that looked for an empty one would be inventing a state the service
//     does not have.
//
// The refusal worth reading: **409 means the sign-in was refused, not completed.**
// Either the provider identity belongs to another user, or — the one that matters —
// the address the provider reported already belongs to an account here, in which
// case this service refuses to sign into it and the caller must sign in locally.
// That is the anti-account-takeover rule and this method does nothing clever with
// it: it returns the problem document like any other.
func (c *Client) CompleteSocialLogin(
	ctx context.Context,
	provider generated.CompleteSocialLoginParamsProvider,
	params *generated.CompleteSocialLoginParams,
) (*generated.Session, bool, error) {
	res, err := c.transport.CompleteSocialLogin(ctx, provider, params)
	if err != nil {
		return nil, false, c.transportError("completeSocialLogin", err)
	}
	defer closeBody(res)

	body, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, false, ProblemFrom("completeSocialLogin", res.StatusCode,
			res.Header.Get("Content-Type"), res.Header.Get(RetryAfterHeader), body, c.redactor)
	}
	if readErr != nil {
		return nil, false, &CallError{
			Operation: "completeSocialLogin", Status: res.StatusCode, redactor: c.redactor,
			message: c.redactor.String("the response body could not be read: " + readErr.Error()),
		}
	}
	if res.StatusCode == http.StatusAccepted {
		return nil, false, MFARequiredFrom("completeSocialLogin", body, c.redactor)
	}

	var probe struct {
		Token          *json.RawMessage `json:"token"`
		LinkedProvider *string          `json:"linked_provider"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return nil, false, &CallError{
			Operation: "completeSocialLogin", Status: res.StatusCode, redactor: c.redactor,
			message: c.redactor.String("the response body is not JSON: " + err.Error()),
		}
	}
	if probe.LinkedProvider != nil && probe.Token == nil {
		return nil, true, nil
	}

	var session generated.Session
	if err := json.Unmarshal(body, &session); err != nil {
		return nil, false, &CallError{
			Operation: "completeSocialLogin", Status: res.StatusCode, redactor: c.redactor,
			message: c.redactor.String("the response body is not a session: " + err.Error()),
		}
	}
	if session.Token == "" {
		return nil, false, &CallError{
			Operation: "completeSocialLogin", Status: res.StatusCode, redactor: c.redactor,
			message: "a 200 from this operation carried neither a token nor a linked_provider. " +
				"The document promises one of exactly two shapes, and a client that guessed " +
				"which one it got would be reporting a completed sign-in that did not happen.",
		}
	}
	return &session, false, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
