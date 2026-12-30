package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/anywaye/identity/internal/oidc"
	"github.com/anywaye/identity/internal/platform/db"
	"github.com/anywaye/identity/internal/tenants"
)

// TenantResolver resolves one request's tenant and application. *tenants.Resolver
// satisfies it; the interface is declared here at the consumer so the middleware
// is testable without a database.
type TenantResolver interface {
	ResolveRequest(ctx context.Context, q db.Querier, key, domain string) (tenants.Resolution, error)
}

// WithTenantResolver mounts request-level tenant resolution. Every entrypoint
// that looks up a user, session or token then sees the resolved tenant in its
// context; without a resolver, direct callers use the explicit default tenant.
func WithTenantResolver(r TenantResolver) Option {
	return func(o *options) {
		if r != nil {
			o.tenantResolver = r
		}
	}
}

func tenantMiddleware(resolver TenantResolver, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Probes touch no identity data. Liveness is unconditional, and a
			// database outage must surface on /readyz rather than as a 400 from
			// a resolver that cannot reach applications.
			if resolver == nil || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				next.ServeHTTP(w, r)
				return
			}

			key, err := requestApplicationKey(r)
			if err != nil {
				writeTenantResolutionError(w, r, logger, err)
				return
			}
			domain := requestDomain(r)

			res, err := resolver.ResolveRequest(r.Context(), nil, key, domain)
			if err != nil {
				writeTenantResolutionError(w, r, logger, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(tenants.WithResolution(r.Context(), res)))
		})
	}
}

func writeTenantResolutionError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	detail := "the application is not one this service knows"
	if errors.Is(err, tenants.ErrApplicationMismatch) {
		detail = "the application does not match the domain this request came from"
	}
	if logger != nil {
		logger.Warn("tenant resolution refused a request", "path", r.URL.Path, "error", err)
	}

	// The /oidc/* surface answers RFC 6749's error object and nothing else.
	if strings.HasPrefix(r.URL.Path, "/oidc/") || strings.HasPrefix(r.URL.Path, "/.well-known/") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
		return
	}
	problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest, detail)
}

// isOIDCProtocolPath names the two protocol endpoints where client_id is a
// dynamically registered OIDC client identifier, not an applications registry
// key. Every other surface keeps its existing client_id alias.
func isOIDCProtocolPath(path string) bool {
	return path == oidc.PathAuthorize || path == oidc.PathToken
}

// requestApplicationKey reads the application registry key named by a request,
// from the query string or the body. Two different keys in one request are
// refused: mapping either one silently to the other's tenant is the defect.
//
// On /oidc/authorize and /oidc/token, client_id is ignored altogether: a public
// PKCE client's id is 32 random bytes registered inside an account, not a row in
// applications. Those endpoints resolve their tenant from an explicit
// application parameter when present, otherwise from Origin/domain with the
// existing default-tenant fallback for unmatched dev hostnames. Isolation still
// holds — an explicit application that disagrees with the domain is a mismatch,
// and the OIDC service validates the client against the resolved tenant/account.
func requestApplicationKey(r *http.Request) (string, error) {
	oidcProtocol := isOIDCProtocolPath(r.URL.Path)
	q := r.URL.Query()
	application := singleKey(q, "application")
	clientID := ""
	if !oidcProtocol {
		clientID = singleKey(q, "client_id")
	}
	if application != "" && clientID != "" && application != clientID {
		return "", tenants.ErrApplicationMismatch
	}
	key := application
	if key == "" {
		key = clientID
	}

	bodyApplication, bodyClientID, err := requestBodyKeys(r, oidcProtocol)
	if err != nil {
		return "", err
	}
	if oidcProtocol {
		bodyClientID = ""
	}
	if bodyApplication != "" && bodyClientID != "" && bodyApplication != bodyClientID {
		return "", tenants.ErrApplicationMismatch
	}
	bodyKey := bodyApplication
	if bodyKey == "" {
		bodyKey = bodyClientID
	}
	if key != "" && bodyKey != "" && key != bodyKey {
		return "", tenants.ErrApplicationMismatch
	}
	if key == "" {
		key = bodyKey
	}
	return key, nil
}

// requestBodyKeys reads the application and client_id fields from a JSON body,
// and on the OIDC protocol endpoints also from a form-encoded body. The raw
// bytes are restored so the downstream handler can parse them itself.
func requestBodyKeys(r *http.Request, oidcProtocol bool) (application, clientID string, err error) {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return "", "", nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		return "", "", err
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if len(raw) > maxRequestBody {
		return "", "", nil
	}
	if oidcProtocol && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		form, err := url.ParseQuery(string(raw))
		if err == nil {
			return singleKey(form, "application"), singleKey(form, "client_id"), nil
		}
		return "", "", nil
	}
	if !json.Valid(raw) {
		return "", "", nil
	}
	var doc struct {
		Application string `json:"application"`
		ClientID    string `json:"client_id"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		return doc.Application, doc.ClientID, nil
	}
	return "", "", nil
}

func singleKey(q map[string][]string, name string) string {
	values := q[name]
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

// requestDomain is the Origin's host when present, otherwise the request's Host
// without its port. An Origin host is an application's origin; a request Host is
// typically identity's own origin, which resolves no application and leaves the
// default tenant as the fallback unless the request named an application.
func requestDomain(r *http.Request) string {
	if host := originHost(r.Header.Get("Origin")); host != "" {
		return host
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}
