package httpapi

import (
	"context"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/tenants"
)

type fakeSocial struct {
	base         string
	applications map[string]tenants.Resolution

	requested        []string
	callbackBases    []string
	callbackTenants  []id.UUID
	callbackContexts []context.Context

	callbackErr    error
	callbackResult auth.LoginResult
}

func newFakeSocial() *fakeSocial {
	return &fakeSocial{
		base: "https://identity.test",
	}
}

func (f *fakeSocial) Lookup(provider string) (oauth.Provider, error) {
	f.requested = append(f.requested, provider)
	if provider != oauth.Google().Name {
		return oauth.Provider{}, auth.ErrSocialNoProviders
	}
	return oauth.Google(), nil
}

func (f *fakeSocial) RedirectBase() string { return f.base }

func (f *fakeSocial) ResolveApplication(_ context.Context, key string) (tenants.Resolution, error) {
	res, ok := f.applications[key]
	if !ok {
		return tenants.Resolution{}, tenants.ErrUnknownApplication
	}
	return res, nil
}

func (f *fakeSocial) Callback(ctx context.Context, in auth.SocialCallbackInput) (auth.LoginResult, error) {
	f.requested = append(f.requested, in.Provider)
	f.callbackBases = append(f.callbackBases, in.RedirectBase)
	f.callbackTenants = append(f.callbackTenants, tenants.TenantIDFromContext(ctx))
	f.callbackContexts = append(f.callbackContexts, ctx)
	return f.callbackResult, f.callbackErr
}

func (f *fakeSocial) ConfirmSocialLink(_ context.Context, _ auth.SocialLinkConfirmInput) (auth.LoginResult, error) {
	return f.callbackResult, f.callbackErr
}
