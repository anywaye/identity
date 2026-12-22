package httpapi

import (
	"context"

	"github.com/anywaye/identity/internal/applications"
	"github.com/anywaye/identity/internal/platform/id"
)

type fakeApplications struct {
	listErr   error
	getErr    error
	createErr error
	updateErr error
	deleteErr error
	apps      []applications.Application
}

func newFakeApplications() *fakeApplications {
	defaultTenant, err := id.Parse(applications.DefaultTenantID)
	if err != nil {
		panic(err)
	}
	return &fakeApplications{
		apps: []applications.Application{
			{
				ID:                   id.MustNew(),
				TenantID:             defaultTenant,
				Key:                  "anywaye",
				Name:                 "Anywaye",
				Kind:                 "web",
				Domain:               "anywaye.com",
				AllowedRedirectBases: []string{},
			},
		},
	}
}

func (f *fakeApplications) List(_ context.Context) ([]applications.Application, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.apps, nil
}

func (f *fakeApplications) Get(_ context.Context, key string) (applications.Application, error) {
	if f.getErr != nil {
		return applications.Application{}, f.getErr
	}
	for _, a := range f.apps {
		if a.Key == key {
			return a, nil
		}
	}
	return applications.Application{}, applications.ErrNotFound
}

func (f *fakeApplications) Create(_ context.Context, in applications.CreateInput) (applications.Application, error) {
	if f.createErr != nil {
		return applications.Application{}, f.createErr
	}
	in, err := applications.ValidateCreateInput(in)
	if err != nil {
		return applications.Application{}, err
	}
	tenantID, err := id.Parse(in.TenantID)
	if err != nil {
		return applications.Application{}, err
	}
	for _, a := range f.apps {
		if a.Key == in.Key {
			return applications.Application{}, applications.ErrKeyTaken
		}
	}
	a := applications.Application{
		ID:                   id.MustNew(),
		TenantID:             tenantID,
		Key:                  in.Key,
		Name:                 in.Name,
		Kind:                 in.Kind,
		Domain:               in.Domain,
		AllowedRedirectBases: in.AllowedRedirectBases,
	}
	f.apps = append(f.apps, a)
	return a, nil
}

func (f *fakeApplications) Update(_ context.Context, key string, in applications.UpdateInput) (applications.Application, error) {
	if f.updateErr != nil {
		return applications.Application{}, f.updateErr
	}
	in, err := applications.ValidateUpdateInput(in)
	if err != nil {
		return applications.Application{}, err
	}
	for i, a := range f.apps {
		if a.Key == key {
			f.apps[i].Name = in.Name
			f.apps[i].Kind = in.Kind
			f.apps[i].Domain = in.Domain
			f.apps[i].AllowedRedirectBases = in.AllowedRedirectBases
			return f.apps[i], nil
		}
	}
	return applications.Application{}, applications.ErrNotFound
}

func (f *fakeApplications) Delete(_ context.Context, key string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	for i, a := range f.apps {
		if a.Key == key {
			f.apps = append(f.apps[:i], f.apps[i+1:]...)
			return nil
		}
	}
	return applications.ErrNotFound
}
