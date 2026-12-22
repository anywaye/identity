package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

// ConnectedAccounts is the user-facing half of the connected_accounts table.
//
// It is an interface at the consumer, like Auth before it: the handlers are
// testable against a double that records which user id it was asked about, and
// the HTTP layer has no dependency on the store's transaction machinery.
// The store's projection carries no token, digest, email or provider uid, so
// there is nothing on the response path that could leak one by accident.
type ConnectedAccounts interface {
	ListForUser(ctx context.Context, tenantID, userID id.UUID) ([]oauth.ConnectedAccount, error)
	DeleteForUser(ctx context.Context, tenantID, accountID, userID id.UUID) error
}

// WithConnectedAccounts mounts the connected-account management routes.
//
// Absent with no store, the same as WithSocial: a deployment that cannot read
// the table serves a clean 404 rather than a route that fails on every call.
func WithConnectedAccounts(store ConnectedAccounts) Option {
	return func(o *options) {
		if store != nil {
			o.connectedAccounts = store
		}
	}
}

func (o options) registerConnectedAccountRoutes(r chiRouter) {
	if o.connectedAccounts == nil {
		return
	}
	r.Get("/v1/connected-accounts", o.sessionCredentialOnly(o.handleListConnectedAccounts))
	r.Delete("/v1/connected-accounts/{id}", o.sessionCredentialOnly(o.handleDeleteConnectedAccount))
}

type connectedAccountResponse struct {
	ID        string `json:"id"`
	Provider  string `json:"provider"`
	CreatedAt string `json:"created_at"`
}

type connectedAccountListResponse struct {
	ConnectedAccounts []connectedAccountResponse `json:"connected_accounts"`
}

// connectedAccountID is the path parameter, kept in one place so the parser and
// the OpenAPI document's parameter name cannot drift apart unnoticed.
const connectedAccountIDParam = "id"

func connectedAccountIDFrom(r *http.Request) (id.UUID, bool) {
	parsed, err := id.Parse(chi.URLParam(r, connectedAccountIDParam))
	if err != nil || parsed.IsZero() {
		return id.UUID{}, false
	}
	return parsed, true
}

func (o options) handleListConnectedAccounts(w http.ResponseWriter, r *http.Request) {
	token := o.presentedToken(r)
	if token == "" {
		unauthorized(w, r)
		return
	}

	user, err := o.auth.Authenticate(r.Context(), token)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthenticated) {
			unauthorized(w, r)
			return
		}
		unexpected(w, r, o.logger, err)
		return
	}

	links, err := o.connectedAccounts.ListForUser(r.Context(), tenants.TenantIDFromContext(r.Context()), user.ID)
	if err != nil {
		unexpected(w, r, o.logger, err)
		return
	}

	out := connectedAccountListResponse{ConnectedAccounts: make([]connectedAccountResponse, 0, len(links))}
	for _, link := range links {
		out.ConnectedAccounts = append(out.ConnectedAccounts, connectedAccountResponse{
			ID:        link.ID.String(),
			Provider:  link.Provider,
			CreatedAt: link.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (o options) handleDeleteConnectedAccount(w http.ResponseWriter, r *http.Request) {
	token := o.presentedToken(r)
	if token == "" {
		unauthorized(w, r)
		return
	}

	user, err := o.auth.Authenticate(r.Context(), token)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthenticated) {
			unauthorized(w, r)
			return
		}
		unexpected(w, r, o.logger, err)
		return
	}

	accountID, ok := connectedAccountIDFrom(r)
	if !ok {
		notFound(w, r)
		return
	}

	if err := o.connectedAccounts.DeleteForUser(r.Context(), tenants.TenantIDFromContext(r.Context()), accountID, user.ID); err != nil {
		switch {
		case errors.Is(err, oauth.ErrNotFound):
			notFound(w, r)
		default:
			unexpected(w, r, o.logger, err)
		}
		return
	}

	noContent(w)
}
