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
	"strings"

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

// requestApplicationKey reads the application or client_id named by a request,
// from the query string or a JSON body. Two different keys in one request are
// refused: mapping either one silently to the other's tenant is the defect.
func requestApplicationKey(r *http.Request) (string, error) {
	q := r.URL.Query()
	key := singleKey(q, "application")
	clientID := singleKey(q, "client_id")
	if key != "" && clientID != "" && key != clientID {
		return "", tenants.ErrApplicationMismatch
	}
	if key == "" {
		key = clientID
	}

	bodyKey := ""
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
		if err != nil {
			return "", err
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if len(raw) <= maxRequestBody && json.Valid(raw) {
			var doc struct {
				Application string `json:"application"`
				ClientID    string `json:"client_id"`
			}
			if err := json.Unmarshal(raw, &doc); err == nil {
				if doc.Application != "" && doc.ClientID != "" && doc.Application != doc.ClientID {
					return "", tenants.ErrApplicationMismatch
				}
				bodyKey = doc.Application
				if bodyKey == "" {
					bodyKey = doc.ClientID
				}
			}
		}
	}
	if key != "" && bodyKey != "" && key != bodyKey {
		return "", tenants.ErrApplicationMismatch
	}
	if key == "" {
		key = bodyKey
	}
	return key, nil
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
