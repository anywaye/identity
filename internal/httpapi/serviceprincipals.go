package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/anywaye/identity/internal/accounts"
	"github.com/anywaye/identity/internal/oidc"
	"github.com/anywaye/identity/internal/platform/id"
)

// ServicePrincipals is the account-owned machine identity use cases, declared
// at the consumer so handlers can be driven without a database.
type ServicePrincipals interface {
	Create(ctx context.Context, in oidc.CreateServicePrincipalInput) (oidc.CreatedServicePrincipal, error)
	List(ctx context.Context, accountID id.UUID) ([]oidc.ServicePrincipal, error)
	Get(ctx context.Context, accountID, rowID id.UUID) (oidc.ServicePrincipal, error)
	Revoke(ctx context.Context, accountID, rowID, by id.UUID, reason string) (oidc.ServicePrincipal, error)
	Rotate(ctx context.Context, accountID, rowID, by id.UUID) (oidc.CreatedServicePrincipal, error)
}

// WithServicePrincipals mounts the service-principal management routes.
func WithServicePrincipals(s ServicePrincipals) Option {
	return func(o *options) {
		if s != nil {
			o.servicePrincipals = s
		}
	}
}

func (o options) registerServicePrincipalRoutes(r chiRouter) {
	if o.servicePrincipals == nil {
		return
	}
	const base = "/v1/accounts/{accountID}/service-principals"
	r.Post(base, o.requireAccountRole(accounts.RoleOwner, o.handleCreateServicePrincipal))
	r.Get(base, o.requireAccountRole(accounts.RoleOwner, o.handleListServicePrincipals))
	r.Get(base+"/{servicePrincipalID}", o.requireAccountRole(accounts.RoleOwner, o.handleGetServicePrincipal))
	r.Delete(base+"/{servicePrincipalID}", o.requireAccountRole(accounts.RoleOwner, o.handleRevokeServicePrincipal))
	r.Post(base+"/{servicePrincipalID}/secret-rotations", o.requireAccountRole(accounts.RoleOwner, o.handleRotateServicePrincipal))
}

type servicePrincipalResponse struct {
	ID         string     `json:"id"`
	ClientID   string     `json:"client_id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	Audiences  []string   `json:"audiences"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

type servicePrincipalCreatedResponse struct {
	servicePrincipalResponse
	ClientSecret string `json:"client_secret"`
}

type createServicePrincipalRequest struct {
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	Audiences  []string `json:"audiences"`
	TTLSeconds int      `json:"ttl_seconds"`
}

type revokeServicePrincipalRequest struct {
	Reason string `json:"reason"`
}

func newServicePrincipalResponse(p oidc.ServicePrincipal) servicePrincipalResponse {
	return servicePrincipalResponse{
		ID: p.ID.String(), ClientID: p.ClientID, Name: p.Name,
		Scopes: p.Scopes, Audiences: p.Audiences,
		CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt,
		LastUsedAt: p.LastUsedAt, RevokedAt: p.RevokedAt,
	}
}

func servicePrincipalIDFrom(r *http.Request) (id.UUID, bool) {
	parsed, err := id.Parse(chi.URLParam(r, "servicePrincipalID"))
	return parsed, err == nil && !parsed.IsZero()
}

func (o options) handleCreateServicePrincipal(w http.ResponseWriter, r *http.Request) {
	user, ok := o.currentUser(w, r)
	if !ok {
		return
	}
	account, _ := accountFrom(r.Context())
	var body *createServicePrincipalRequest
	if !decodeBody(w, r, &body) {
		return
	}
	created, err := o.servicePrincipals.Create(r.Context(), oidc.CreateServicePrincipalInput{
		AccountID: account.ID, CreatedBy: user.ID, Name: body.Name,
		Scopes: body.Scopes, Audiences: body.Audiences,
		TTL: time.Duration(body.TTLSeconds) * time.Second,
	})
	if err != nil {
		o.writeServicePrincipalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, servicePrincipalCreatedResponse{
		servicePrincipalResponse: newServicePrincipalResponse(created.Principal),
		ClientSecret:             created.Secret,
	})
}

func (o options) handleListServicePrincipals(w http.ResponseWriter, r *http.Request) {
	account, _ := accountFrom(r.Context())
	list, err := o.servicePrincipals.List(r.Context(), account.ID)
	if err != nil {
		o.writeServicePrincipalError(w, r, err)
		return
	}
	items := make([]servicePrincipalResponse, 0, len(list))
	for _, p := range list {
		items = append(items, newServicePrincipalResponse(p))
	}
	writeJSON(w, http.StatusOK, items)
}

func (o options) handleGetServicePrincipal(w http.ResponseWriter, r *http.Request) {
	account, _ := accountFrom(r.Context())
	rowID, ok := servicePrincipalIDFrom(r)
	if !ok {
		notFound(w, r)
		return
	}
	p, err := o.servicePrincipals.Get(r.Context(), account.ID, rowID)
	if err != nil {
		o.writeServicePrincipalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, newServicePrincipalResponse(p))
}

func (o options) handleRevokeServicePrincipal(w http.ResponseWriter, r *http.Request) {
	user, ok := o.currentUser(w, r)
	if !ok {
		return
	}
	account, _ := accountFrom(r.Context())
	rowID, ok := servicePrincipalIDFrom(r)
	if !ok {
		notFound(w, r)
		return
	}
	var body *revokeServicePrincipalRequest
	if !decodeBody(w, r, &body) {
		return
	}
	p, err := o.servicePrincipals.Revoke(r.Context(), account.ID, rowID, user.ID, body.Reason)
	if err != nil {
		o.writeServicePrincipalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, newServicePrincipalResponse(p))
}

func (o options) handleRotateServicePrincipal(w http.ResponseWriter, r *http.Request) {
	user, ok := o.currentUser(w, r)
	if !ok {
		return
	}
	account, _ := accountFrom(r.Context())
	rowID, ok := servicePrincipalIDFrom(r)
	if !ok {
		notFound(w, r)
		return
	}
	rotated, err := o.servicePrincipals.Rotate(r.Context(), account.ID, rowID, user.ID)
	if err != nil {
		o.writeServicePrincipalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, servicePrincipalCreatedResponse{
		servicePrincipalResponse: newServicePrincipalResponse(rotated.Principal),
		ClientSecret:             rotated.Secret,
	})
}

func (o options) writeServicePrincipalError(w http.ResponseWriter, r *http.Request, err error) {
	var fieldError *oidc.FieldError
	switch {
	case errors.Is(err, oidc.ErrNotFound):
		notFound(w, r)
	case errors.As(err, &fieldError):
		writeProblem(w, r, newProblem(http.StatusUnprocessableEntity, CodeValidationFailed).
			withDetail("the request has an invalid field").
			withFieldErrors([]FieldError{{Field: fieldError.Field, Code: fieldError.Code}}))
	default:
		unexpected(w, r, o.logger, err)
	}
}
