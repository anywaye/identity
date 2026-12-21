package httpapi

import (
	"context"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
)

type fakeSocial struct {
	base     string
	allowed  []string
	projects map[string][]string

	requested     []string
	callbackBases []string

	callbackErr    error
	callbackResult auth.LoginResult
}

func newFakeSocial() *fakeSocial {
	return &fakeSocial{
		base: "https://identity.test",
		allowed: []string{
			"https://identity.test",
			"https://anywaye.com",
			"https://www.anywaye.com",
			"https://kawibot.com",
			"https://www.kawibot.com",
		},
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

func (f *fakeSocial) AllowedRedirectBases() []string { return f.allowed }

func (f *fakeSocial) ProjectRedirectBases(project string) ([]string, bool) {
	bases, ok := f.projects[project]
	return bases, ok
}

func (f *fakeSocial) Callback(_ context.Context, in auth.SocialCallbackInput) (auth.LoginResult, error) {
	f.requested = append(f.requested, in.Provider)
	f.callbackBases = append(f.callbackBases, in.RedirectBase)
	return f.callbackResult, f.callbackErr
}

func (f *fakeSocial) ConfirmSocialLink(_ context.Context, _ auth.SocialLinkConfirmInput) (auth.LoginResult, error) {
	return f.callbackResult, f.callbackErr
}
