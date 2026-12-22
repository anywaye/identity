package applications

import (
	"errors"
	"fmt"
	"strings"

	"github.com/anywaye/identity/internal/config"
	"github.com/anywaye/identity/internal/platform/id"
)

var (
	ErrNotFound = errors.New("application not found")

	ErrKeyTaken = errors.New("application key already in use")

	// ErrUnknownTenant means a staff write named a tenant_id with no row in
	// tenants. The database's foreign key would refuse it too, but returning a
	// validation error keeps a typo from reading like an internal failure.
	ErrUnknownTenant = errors.New("tenant does not exist")
)

// DefaultTenantID is the id of the seeded 'anywaye' tenant, written into
// migrations/00046_tenants.sql. A staff create that omits tenant_id lands here,
// which keeps callers that predate the tenant surface working unchanged.
const DefaultTenantID = "00000000-0000-4000-8000-000000000001"

// Application is a platform-owned application that consumes identity. Its
// tenant_id is the isolation boundary its users, sessions and connected
// accounts belong to; allowed_redirect_bases are the bare origins that a
// redirect for this application may target.
type Application struct {
	ID                   id.UUID
	TenantID             id.UUID
	Key                  string
	Name                 string
	Kind                 string
	Domain               string
	AllowedRedirectBases []string
	CreatedAt            string
}

// CreateInput is a staff application registration. An empty TenantID selects
// the default tenant; AllowedRedirectBases must be bare http(s) origins.
type CreateInput struct {
	Key                  string
	Name                 string
	Kind                 string
	Domain               string
	TenantID             string
	AllowedRedirectBases []string
}

// UpdateInput is a staff application update. An application's tenant is fixed
// at creation: moving an application between tenants would move its whole
// identity population across an isolation boundary in one write.
type UpdateInput struct {
	Name                 string
	Kind                 string
	Domain               string
	AllowedRedirectBases []string
}

// FieldError is a per-field validation failure.
type FieldError struct {
	Field string
	Code  string
}

func (e *FieldError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Code)
}

func fieldErr(field, code string) error {
	return &FieldError{Field: field, Code: code}
}

// ValidateKey checks the shape of an application key.
func ValidateKey(key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return fieldErr("key", "required")
	}
	if len(key) > 63 {
		return fieldErr("key", "too_long")
	}
	if !validKeyShape(key) {
		return fieldErr("key", "invalid_format")
	}
	return nil
}

func validKeyShape(key string) bool {
	if len(key) == 0 || len(key) > 63 {
		return false
	}
	for i, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
		if r == '-' && (i == 0 || i == len(key)-1) {
			return false
		}
	}
	return true
}

// ValidateTenantID parses a staff-supplied tenant id. An empty value returns
// the zero UUID so CreateInput can resolve it to DefaultTenantID; an explicit
// value must be a real UUID and not the nil one.
func ValidateTenantID(raw string) (id.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return id.UUID{}, nil
	}
	parsed, err := id.Parse(trimmed)
	if err != nil || parsed.IsZero() {
		return id.UUID{}, fieldErr("tenant_id", "invalid_format")
	}
	return parsed, nil
}

// ValidateAllowedRedirectBases normalises a staff-supplied list of bare
// origins. A path, query, fragment or userinfo is refused: the value is
// compared as a whole origin at redirect time, so a base carrying a path would
// either never match or match a different path than the one a reader expects.
func ValidateAllowedRedirectBases(bases []string) ([]string, error) {
	out := make([]string, 0, len(bases))
	for _, entry := range bases {
		origin, err := config.ParseRedirectOrigin(entry)
		if err != nil {
			return nil, fieldErr("allowed_redirect_bases", "invalid_format")
		}
		out = append(out, origin)
	}
	return out, nil
}

// ValidateCreateInput validates and normalises a staff create.
func ValidateCreateInput(in CreateInput) (CreateInput, error) {
	if err := ValidateKey(in.Key); err != nil {
		return CreateInput{}, err
	}
	if strings.TrimSpace(in.Name) == "" {
		return CreateInput{}, fieldErr("name", "required")
	}
	if strings.TrimSpace(in.Domain) == "" {
		return CreateInput{}, fieldErr("domain", "required")
	}
	if in.Kind == "" {
		in.Kind = "web"
	}
	tenantID, err := ValidateTenantID(in.TenantID)
	if err != nil {
		return CreateInput{}, err
	}
	if tenantID.IsZero() {
		in.TenantID = DefaultTenantID
	} else {
		in.TenantID = tenantID.String()
	}
	bases, err := ValidateAllowedRedirectBases(in.AllowedRedirectBases)
	if err != nil {
		return CreateInput{}, err
	}
	in.AllowedRedirectBases = bases
	return in, nil
}

// ValidateUpdateInput validates and normalises a staff update.
func ValidateUpdateInput(in UpdateInput) (UpdateInput, error) {
	if strings.TrimSpace(in.Name) == "" {
		return UpdateInput{}, fieldErr("name", "required")
	}
	if strings.TrimSpace(in.Domain) == "" {
		return UpdateInput{}, fieldErr("domain", "required")
	}
	if in.Kind == "" {
		in.Kind = "web"
	}
	bases, err := ValidateAllowedRedirectBases(in.AllowedRedirectBases)
	if err != nil {
		return UpdateInput{}, err
	}
	in.AllowedRedirectBases = bases
	return in, nil
}
