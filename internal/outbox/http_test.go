package outbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/platform/id"
)

func TestHTTPPublisherPostsTheEnvelope(t *testing.T) {
	var got Envelope
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	envelope, err := NewServicePrincipalRevoked(time.Now(), id.MustNew(), id.MustNew(), "principal-1", id.MustNew())
	if err != nil {
		t.Fatal(err)
	}
	publisher := NewHTTPPublisher(srv.URL, "secret")
	if err := publisher.Publish(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer secret" || got.Type != EventServicePrincipalRevoked {
		t.Fatalf("webhook saw auth=%q type=%q", auth, got.Type)
	}
}
