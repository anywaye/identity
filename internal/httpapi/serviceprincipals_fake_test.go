package httpapi

import (
	"context"
	"time"

	"github.com/anywaye/identity/internal/oidc"
	"github.com/anywaye/identity/internal/platform/id"
)

// fakeServicePrincipals is the walk/matrix double: it lets route tables see the
// management surface without involving Postgres.
type fakeServicePrincipals struct{}

func newFakeServicePrincipals() fakeServicePrincipals { return fakeServicePrincipals{} }

var fakePrincipal = oidc.ServicePrincipal{
	ID: id.MustNew(), AccountID: id.MustNew(), ClientID: "fake-client", Name: "fake",
	Scopes: []string{oidc.ScopeTunnelsWrite}, Audiences: []string{oidc.AudienceBoax},
	CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	ExpiresAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
}

func (fakeServicePrincipals) Create(context.Context, oidc.CreateServicePrincipalInput) (oidc.CreatedServicePrincipal, error) {
	return oidc.CreatedServicePrincipal{Principal: fakePrincipal, Secret: "fake-secret"}, nil
}
func (fakeServicePrincipals) List(context.Context, id.UUID) ([]oidc.ServicePrincipal, error) {
	return []oidc.ServicePrincipal{fakePrincipal}, nil
}
func (fakeServicePrincipals) Get(context.Context, id.UUID, id.UUID) (oidc.ServicePrincipal, error) {
	return fakePrincipal, nil
}
func (fakeServicePrincipals) Revoke(context.Context, id.UUID, id.UUID, id.UUID, string) (oidc.ServicePrincipal, error) {
	return fakePrincipal, nil
}
func (fakeServicePrincipals) Rotate(context.Context, id.UUID, id.UUID, id.UUID) (oidc.CreatedServicePrincipal, error) {
	return oidc.CreatedServicePrincipal{Principal: fakePrincipal, Secret: "fake-secret"}, nil
}
