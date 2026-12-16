package oidc

import (
	"context"
	"regexp"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/tenancy"
)

// audienceContextKey carries the `audience` form parameter on /oidc/token.
// zitadel's ClientCredentialsRequest has no audience field, but OAuth clients
// (including frpc) send one, and an audience-scoped token is the whole point of
// a reusable machine identity.
type audienceContextKey struct{}

func WithTokenAudience(ctx context.Context, audience string) context.Context {
	return context.WithValue(ctx, audienceContextKey{}, audience)
}

func TokenAudience(ctx context.Context) string {
	audience, _ := ctx.Value(audienceContextKey{}).(string)
	return audience
}

// sandboxContextKey carries the `sandbox_id` form parameter for the session
// tunnel audience. The signed token pins the sandbox so one sandbox cannot
// claim another sandbox hostname.
type sandboxContextKey struct{}

func WithTokenSandboxID(ctx context.Context, sandboxID string) context.Context {
	return context.WithValue(ctx, sandboxContextKey{}, sandboxID)
}

func TokenSandboxID(ctx context.Context) string {
	sandboxID, _ := ctx.Value(sandboxContextKey{}).(string)
	return sandboxID
}

// ttlContextKey carries the requested lifetime for a machine tunnel token.
// The session relay may outlive the default fifteen minutes, so the caller
// pins the token to the grant it is about to sign.
type ttlContextKey struct{}

func WithTokenTTL(ctx context.Context, seconds int) context.Context {
	return context.WithValue(ctx, ttlContextKey{}, seconds)
}

func TokenTTL(ctx context.Context) int {
	seconds, _ := ctx.Value(ttlContextKey{}).(int)
	return seconds
}

// reasonContextKey carries the operator's reason for a grant. zitadel's
// ClientCredentialsRequest has no such field, and the context the library hands
// to both grant methods is the only place a caller can attach one without
// inventing a parallel credential path.
type reasonContextKey struct{}

func WithTokenReason(ctx context.Context, reason string) context.Context {
	return context.WithValue(ctx, reasonContextKey{}, reason)
}

func TokenReason(ctx context.Context) string {
	reason, _ := ctx.Value(reasonContextKey{}).(string)
	return reason
}

// traceIDContextKey carries the end-to-end correlation id: what the fleet calls
// trace_id in problem documents and reads from X-Trace-Id on the wire. It is
// deliberately not called request_id — that name is taken by an existing
// per-service field and reusing it would corrupt the join this value exists for.
type traceIDContextKey struct{}

func WithTokenTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceIDContextKey{}, traceID)
}

func TokenTraceID(ctx context.Context) string {
	traceID, _ := ctx.Value(traceIDContextKey{}).(string)
	return traceID
}

const (
	maxTokenReasonLength  = 256
	maxTokenTraceIDLength = 128
)

// validateTokenMetadata bounds the two fields that travel from a request into
// a signed token and an audit event. Both are caller-supplied text, both reach
// logs, so an unbounded value is a log-injection and storage-amplification
// vector rather than a convenience.
func validateTokenMetadata(reason, traceID string) error {
	if len(reason) > maxTokenReasonLength || hasControlRunes(reason) {
		return oidc.ErrInvalidRequest().WithDescription("reason is too long or contains control characters")
	}
	if len(traceID) > maxTokenTraceIDLength || hasControlRunes(traceID) {
		return oidc.ErrInvalidRequest().WithDescription("trace_id is too long or contains control characters")
	}
	return nil
}

func hasControlRunes(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// sandboxIDPattern is the same bounded, printable shape the rest of the fleet
// signs into a token: it reaches logs and a verifier parses it on every request.
var sandboxIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// servicePrincipalRequest is the token request the library passes back to
// CreateAccessToken and the private-claims hook. Its subject is the principal's
// row ID, not a user ID, and its audience is the resource it may reach.
type servicePrincipalRequest struct {
	principal ServicePrincipal
	audience  string
	scopes    []string
	sandboxID string
	ttl       time.Duration
	reason    string
	traceID   string
}

func (r servicePrincipalRequest) GetSubject() string    { return r.principal.ID.String() }
func (r servicePrincipalRequest) GetAudience() []string { return []string{r.audience} }
func (r servicePrincipalRequest) GetScopes() []string   { return r.scopes }

// servicePrincipalClient is the op.Client shape of a machine identity. It
// embeds protocolClient for the 15 methods a service principal never uses and
// overrides the ones that decide which grant and token type are allowed.
type servicePrincipalClient struct {
	protocolClient
}

func (s *Storage) servicePrincipalClient(p ServicePrincipal) op.Client {
	base := protocolClient{client: Client{
		ClientID:   p.ClientID,
		Scopes:     p.Scopes,
		GrantTypes: []string{GrantClientCredentials},
	}}
	return servicePrincipalClient{protocolClient: base}
}

func (c servicePrincipalClient) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeClientCredentials}
}

func (c servicePrincipalClient) ResponseTypes() []oidc.ResponseType { return nil }

func (c servicePrincipalClient) LoginURL(string) string { return "" }

func (c servicePrincipalClient) IsScopeAllowed(scope string) bool {
	return slices.Contains(c.client.Scopes, scope)
}

// ClientCredentials authenticates a machine identity. The lookup runs inside a
// credential transaction because service_principals is an account-scoped table:
// without the presented digest on the transaction, RLS would show no rows at
// all. A revoked or expired principal is the same refusal as a bad secret, so
// a caller cannot learn which half of the pair was wrong.
func (s *Storage) ClientCredentials(ctx context.Context, clientID, secret string) (op.Client, error) {
	digest := SecretDigest(secret)
	var principal ServicePrincipal
	err := tenancy.CredentialResolver{TxRunner: s.store.TxRunner()}.Do(ctx, digest, func(ctx context.Context, q db.Querier) error {
		found, err := s.store.FindServicePrincipal(ctx, q, clientID, digest)
		if err != nil {
			return err
		}
		principal = found
		return nil
	})
	if err != nil {
		return nil, ErrInvalidSecret
	}
	if !principal.Active(s.clk.Now()) {
		return nil, ErrInvalidSecret
	}
	return s.servicePrincipalClient(principal), nil
}

// ClientCredentialsTokenRequest narrows the requested scopes and audience to
// what the principal was registered for. The library does no scope validation
// on this grant, so this is the only place that can refuse a widened request.
func (s *Storage) ClientCredentialsTokenRequest(ctx context.Context, clientID string, scopes []string) (op.TokenRequest, error) {
	digest := TokenDigestFromContext(ctx)
	if digest == "" {
		return nil, ErrInvalidSecret
	}
	var principal ServicePrincipal
	err := tenancy.CredentialResolver{TxRunner: s.store.TxRunner()}.Do(ctx, digest, func(ctx context.Context, q db.Querier) error {
		found, err := s.store.FindServicePrincipal(ctx, q, clientID, digest)
		if err != nil {
			return err
		}
		principal = found
		return nil
	})
	if err != nil || !principal.Active(s.clk.Now()) {
		return nil, ErrInvalidSecret
	}

	audience := TokenAudience(ctx)
	if audience == "" {
		audience = principal.Audiences[0]
	}
	if !slices.Contains(principal.Audiences, audience) {
		return nil, oidc.ErrInvalidScope().WithDescription("audience is not registered for this principal")
	}

	sandboxID := TokenSandboxID(ctx)
	if audience == AudienceBoaxSession {
		if !sandboxIDPattern.MatchString(sandboxID) {
			return nil, oidc.ErrInvalidRequest().WithDescription("sandbox_id is required for a session tunnel token")
		}
	} else {
		sandboxID = ""
	}

	granted := scopes
	if len(granted) == 0 {
		granted = principal.Scopes
	}
	for _, scope := range granted {
		if !slices.Contains(principal.Scopes, scope) || !IsSupportedScope(scope) {
			return nil, oidc.ErrInvalidScope().WithDescription("scope is not registered for this principal")
		}
	}
	ttl := AccessTokenTTL
	if seconds := TokenTTL(ctx); seconds > 0 {
		ttl = time.Duration(seconds) * time.Second
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}
	reason, traceID := TokenReason(ctx), TokenTraceID(ctx)
	if err := validateTokenMetadata(reason, traceID); err != nil {
		return nil, err
	}
	return servicePrincipalRequest{
		principal: principal, audience: audience, scopes: granted,
		sandboxID: sandboxID, ttl: ttl, reason: reason, traceID: traceID,
	}, nil
}

// GetPrivateClaimsFromRequest adds machine claims without disturbing human
// tokens. The library passes already userinfo-filtered scopes to this hook; the
// local filter keeps that property if a caller ever passes the raw list.
func (s *Storage) GetPrivateClaimsFromRequest(ctx context.Context, request op.TokenRequest, scopes []string) (map[string]any, error) {
	if machine, ok := request.(servicePrincipalRequest); ok {
		claims := map[string]any{
			"scope":      spaceDelimited(machine.scopes),
			"account_id": machine.principal.AccountID.String(),
			"kind":       "service",
		}
		if machine.sandboxID != "" {
			claims["sandbox_id"] = machine.sandboxID
		}
		if machine.reason != "" {
			claims["reason"] = machine.reason
		}
		if machine.traceID != "" {
			claims["trace_id"] = machine.traceID
		}
		return claims, nil
	}
	restricted := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		switch scope {
		case ScopeProfile, ScopeEmail, "address", "phone":
		default:
			restricted = append(restricted, scope)
		}
	}
	// The audience may be a RESOURCE the client registered, so it is not a
	// client id. The request carries the client id separately; using the
	// audience here would look the registration up under the wrong key.
	clientID := ""
	if withID, ok := request.(interface{ GetClientID() string }); ok {
		clientID = withID.GetClientID()
	}
	claims, err := s.GetPrivateClaimsFromScopes(ctx, request.GetSubject(), clientID, restricted)
	if err != nil {
		return nil, err
	}
	if accountID := requestedAccount(request); accountID != nil {
		claims["account_id"] = accountID.String()
	}
	return claims, nil
}

// tokenDigestContextKey is the digest carried from ClientCredentials into
// ClientCredentialsTokenRequest. The library calls both with the same context.
type tokenDigestContextKey struct{}

func TokenDigestFromContext(ctx context.Context) string {
	digest, _ := ctx.Value(tokenDigestContextKey{}).(string)
	return digest
}

// withTokenDigest is called by ClientCredentials via a context the caller
// cannot spoof: both methods are invoked by the library in one request.
func WithTokenDigest(ctx context.Context, digest string) context.Context {
	return context.WithValue(ctx, tokenDigestContextKey{}, digest)
}
