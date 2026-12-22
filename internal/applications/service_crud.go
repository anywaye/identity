package applications

import (
	"context"
)

// Create validates and inserts a new application.
func (s *Service) Create(ctx context.Context, in CreateInput) (Application, error) {
	in, err := ValidateCreateInput(in)
	if err != nil {
		return Application{}, err
	}
	if s == nil || s.store == nil || s.read == nil {
		return Application{}, ErrNotFound
	}
	q := s.read.Queryer()
	exists, err := s.store.TenantExists(ctx, q, in.TenantID)
	if err != nil {
		return Application{}, err
	}
	if !exists {
		return Application{}, ErrUnknownTenant
	}
	return s.store.Create(ctx, q, in)
}

// Update modifies an existing application.
func (s *Service) Update(ctx context.Context, key string, in UpdateInput) (Application, error) {
	in, err := ValidateUpdateInput(in)
	if err != nil {
		return Application{}, err
	}
	if s == nil || s.store == nil || s.read == nil {
		return Application{}, ErrNotFound
	}
	return s.store.Update(ctx, s.read.Queryer(), key, in)
}

// Delete removes an application by key.
func (s *Service) Delete(ctx context.Context, key string) error {
	if s == nil || s.store == nil || s.read == nil {
		return ErrNotFound
	}
	return s.store.Delete(ctx, s.read.Queryer(), key)
}
