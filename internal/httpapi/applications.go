package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/anywaye/identity/internal/applications"
)

// Applications is the registry use case the v1 routes need.
type Applications interface {
	List(ctx context.Context) ([]applications.Application, error)
	Get(ctx context.Context, key string) (applications.Application, error)
	Create(ctx context.Context, in applications.CreateInput) (applications.Application, error)
	Update(ctx context.Context, key string, in applications.UpdateInput) (applications.Application, error)
	Delete(ctx context.Context, key string) error
}

// WithApplications mounts the application registry surface.
func WithApplications(a Applications) Option {
	return func(o *options) {
		if a != nil {
			o.applications = a
		}
	}
}

type applicationResponse struct {
	ID                   string   `json:"id"`
	TenantID             string   `json:"tenant_id"`
	Key                  string   `json:"key"`
	Name                 string   `json:"name"`
	Kind                 string   `json:"kind"`
	Domain               string   `json:"domain"`
	AllowedRedirectBases []string `json:"allowed_redirect_bases"`
}

type createApplicationRequest struct {
	Key                  string   `json:"key"`
	Name                 string   `json:"name"`
	Kind                 string   `json:"kind"`
	Domain               string   `json:"domain"`
	TenantID             string   `json:"tenant_id"`
	AllowedRedirectBases []string `json:"allowed_redirect_bases"`
}

type updateApplicationRequest struct {
	Name                 string   `json:"name"`
	Kind                 string   `json:"kind"`
	Domain               string   `json:"domain"`
	TenantID             string   `json:"tenant_id"`
	AllowedRedirectBases []string `json:"allowed_redirect_bases"`
}

func applicationToResponse(a applications.Application) applicationResponse {
	bases := a.AllowedRedirectBases
	if bases == nil {
		bases = []string{}
	}
	return applicationResponse{
		ID:                   a.ID.String(),
		TenantID:             a.TenantID.String(),
		Key:                  a.Key,
		Name:                 a.Name,
		Kind:                 a.Kind,
		Domain:               a.Domain,
		AllowedRedirectBases: bases,
	}
}

func (o options) registerApplicationRoutes(r chiRouter) {
	if o.applications == nil {
		return
	}
	r.Get("/v1/applications", o.handleListApplications)
	r.Get("/v1/applications/{key}", o.handleGetApplication)
	r.Post("/v1/applications", o.requireStaffSession(o.handleCreateApplication))
	r.Patch("/v1/applications/{key}", o.requireStaffSession(o.handleUpdateApplication))
	r.Delete("/v1/applications/{key}", o.requireStaffSession(o.handleDeleteApplication))
}

func (o options) handleListApplications(w http.ResponseWriter, r *http.Request) {
	list, err := o.applications.List(r.Context())
	if err != nil {
		problemFor(w, r, http.StatusInternalServerError, "internal_error", "could not list applications")
		return
	}
	out := make([]applicationResponse, 0, len(list))
	for _, a := range list {
		out = append(out, applicationToResponse(a))
	}
	writeJSON(w, http.StatusOK, out)
}

func (o options) handleGetApplication(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	app, err := o.applications.Get(r.Context(), key)
	if err != nil {
		if err == applications.ErrNotFound {
			problemFor(w, r, http.StatusNotFound, "not_found", "application not found")
			return
		}
		problemFor(w, r, http.StatusInternalServerError, "internal_error", "could not get application")
		return
	}
	writeJSON(w, http.StatusOK, applicationToResponse(app))
}

func writeApplicationWriteError(w http.ResponseWriter, r *http.Request, err error, action string) {
	switch {
	case err == applications.ErrKeyTaken:
		problemFor(w, r, http.StatusConflict, "conflict", "application key already in use")
	case err == applications.ErrUnknownTenant:
		problemFor(w, r, http.StatusUnprocessableEntity, "validation_failed",
			"tenant_id: unknown_tenant — no tenant exists with that id")
	case err == applications.ErrNotFound:
		problemFor(w, r, http.StatusNotFound, "not_found", "application not found")
	default:
		var fe *applications.FieldError
		if errors.As(err, &fe) {
			problemFor(w, r, http.StatusUnprocessableEntity, "validation_failed", fe.Error())
			return
		}
		problemFor(w, r, http.StatusInternalServerError, "internal_error", "could not "+action+" application")
	}
}

func (o options) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	var body *createApplicationRequest
	if !decodeBody(w, r, &body) {
		return
	}
	if body == nil {
		problemFor(w, r, http.StatusUnprocessableEntity, "validation_failed", "invalid body")
		return
	}
	app, err := o.applications.Create(r.Context(), applications.CreateInput{
		Key:                  body.Key,
		Name:                 body.Name,
		Kind:                 body.Kind,
		Domain:               body.Domain,
		TenantID:             body.TenantID,
		AllowedRedirectBases: body.AllowedRedirectBases,
	})
	if err != nil {
		writeApplicationWriteError(w, r, err, "create")
		return
	}
	writeJSON(w, http.StatusCreated, applicationToResponse(app))
}

func (o options) handleUpdateApplication(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	var body *updateApplicationRequest
	if !decodeBody(w, r, &body) {
		return
	}
	if body == nil {
		problemFor(w, r, http.StatusUnprocessableEntity, "validation_failed", "invalid body")
		return
	}
	if body.TenantID != "" {
		problemFor(w, r, http.StatusUnprocessableEntity, "validation_failed",
			"tenant_id: immutable — an application cannot be moved between tenants")
		return
	}
	app, err := o.applications.Update(r.Context(), key, applications.UpdateInput{
		Name:                 body.Name,
		Kind:                 body.Kind,
		Domain:               body.Domain,
		AllowedRedirectBases: body.AllowedRedirectBases,
	})
	if err != nil {
		writeApplicationWriteError(w, r, err, "update")
		return
	}
	writeJSON(w, http.StatusOK, applicationToResponse(app))
}

func (o options) handleDeleteApplication(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	if err := o.applications.Delete(r.Context(), key); err != nil {
		if err == applications.ErrNotFound {
			problemFor(w, r, http.StatusNotFound, "not_found", "application not found")
			return
		}
		problemFor(w, r, http.StatusInternalServerError, "internal_error", "could not delete application")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
