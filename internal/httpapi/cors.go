package httpapi

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/anywaye/identity/internal/oidc"
)

// OriginSource is the live union of origins clients have registered. It is a
// read, not a cache: a registration or a revocation changes the answer on the
// next protocol request, and a process restart is not an acceptable way to
// make a CORS grant take effect.
type OriginSource interface {
	AllowedOrigins(ctx context.Context) ([]string, error)
}

// protocolCORSMethods is the whole CORS surface, and it is deliberately a
// closed table. Credential, session, login and registration routes are absent
// from it: a browser on another origin has no reason to read a session token,
// and the login-CSRF decision stays on this origin. /oidc/revoke is absent
// because this service does not mount that route.
var protocolCORSMethods = map[string][]string{
	oidc.PathToken:                    {http.MethodPost, http.MethodOptions},
	oidc.PathUserinfo:                 {http.MethodGet, http.MethodPost, http.MethodOptions},
	oidc.PathDiscovery:                {http.MethodGet, http.MethodOptions},
	oidc.PathOAuthAuthorizationServer: {http.MethodGet, http.MethodOptions},
	oidc.PathJWKS:                     {http.MethodGet, http.MethodOptions},
}

// corsMiddleware reflects an Origin only when it is one an account owner
// registered on a live client. It never sends a wildcard and never sends
// Access-Control-Allow-Credentials: the protocol endpoints are called with a
// client_id, a code and a PKCE verifier, not with a browser's ambient cookie.
// A failed or missing allow-list is a refusal, not a grant.
func corsMiddleware(source OriginSource, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods, isProtocol := protocolCORSMethods[r.URL.Path]
		if !isProtocol {
			next.ServeHTTP(w, r)
			return
		}

		// A cache that ignores Origin would otherwise serve a response carrying
		// one client's ACAO to a different origin. Vary costs nothing and grants
		// nothing, so it is sent even on a refused request.
		w.Header().Add("Vary", "Origin")

		origin := r.Header.Get("Origin")
		if origin == "" || source == nil {
			refuse(w, r, next)
			return
		}
		allowed, err := source.AllowedOrigins(r.Context())
		if err != nil || !slices.Contains(allowed, origin) {
			refuse(w, r, next)
			return
		}

		header := w.Header()
		header.Set("Access-Control-Allow-Origin", origin)
		if r.Method != http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		header.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
		header.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		header.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
	})
}

// refuse answers a preflight with no grant and does not forward it: a browser
// asking whether it may call a token endpoint is not a token request, and
// forwarding it to the protocol handler would let an unregistered origin drive
// that handler with no session and no code.
func refuse(w http.ResponseWriter, r *http.Request, next http.Handler) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	next.ServeHTTP(w, r)
}
