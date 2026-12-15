package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func audienceClientBody(audience string) string {
	return fmt.Sprintf(`{"name":"Desktop product","redirect_uris":[%q],`+
		`"grant_types":["authorization_code"],"scopes":["openid"],`+
		`"token_endpoint_auth_method":"none","audience":%q}`, oidcTestRedirect, audience)
}

func TestAClientRegistrationReturnsAndStoresItsResourceAudience(t *testing.T) {
	t.Parallel()

	f := newOIDCFixture(t)
	rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients",
		audienceClientBody("gateway"), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST a client with an audience = %d, want 201; body: %s", rec.Code, rec.Body)
	}
	if rec.JSON["audience"] != "gateway" {
		t.Errorf("201 audience = %v, want gateway; body: %s", rec.JSON["audience"], rec.Body)
	}

	id, _ := rec.JSON["id"].(string)
	for _, target := range []string{
		"/v1/accounts/" + f.account.String() + "/oidc-clients/" + id,
		"/v1/accounts/" + f.account.String() + "/oidc-clients",
	} {
		read := f.do(t, http.MethodGet, target, "", nil)
		if read.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200; body: %s", target, read.Code, read.Body)
		}
		var object map[string]any = read.JSON
		if target == "/v1/accounts/"+f.account.String()+"/oidc-clients" {
			var list []map[string]any
			if err := json.Unmarshal(read.Body.Bytes(), &list); err != nil {
				t.Fatalf("decoding the client list: %v", err)
			}
			if len(list) != 1 {
				t.Fatalf("the list has %d entries, want 1", len(list))
			}
			object = list[0]
		}
		if object["audience"] != "gateway" {
			t.Errorf("GET %s audience = %v, want gateway; body: %s", target, object["audience"], read.Body)
		}
	}
}

func TestRegistrationOmitsAudienceWhenNoneWasChosen(t *testing.T) {
	t.Parallel()

	f := newOIDCFixture(t)
	client := f.registerClient(t)
	rec := f.do(t, http.MethodGet, "/v1/accounts/"+f.account.String()+"/oidc-clients/"+client.ID, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	if _, present := rec.JSON["audience"]; present {
		t.Errorf("a client with no resource audience carried one: %s", rec.Body)
	}
}

func TestRegistrationRefusesAnAudienceOutsideTheSessionTokenShape(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		audience string
	}{
		{name: "uppercase", audience: "Gateway"},
		{name: "leading digit", audience: "1gateway"},
		{name: "underscore", audience: "data_engine"},
		{name: "a URL", audience: "https://gateway.example.com"},
		{name: "too long", audience: "a" + strings.Repeat("b", 64)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := newOIDCFixture(t)
			rec := f.do(t, http.MethodPost, "/v1/accounts/"+f.account.String()+"/oidc-clients",
				audienceClientBody(tt.audience), nil)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("POST = %d, want 422; body: %s", rec.Code, rec.Body)
			}
			p := decodeProblem(t, rec.ResponseRecorder)
			want := []FieldError{{Field: "audience", Code: "invalid_format"}}
			if !slices.Equal(p.Errors, want) {
				t.Errorf("errors = %v, want %v", p.Errors, want)
			}
		})
	}
}
