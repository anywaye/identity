package courier

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anywaye/identity/internal/platform/id"
	"github.com/anywaye/identity/internal/recovery"
)

func TestTheSocialLinkURLNamesTheProviderTheMailNames(t *testing.T) {
	const userID = "6f5d4c3b-2a19-4e8f-9c07-1b2d3e4f5061"
	const token = "the-mailed-token"

	var seen map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&seen)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"status":"accepted","message_id":"m","event_id":"e",` +
			`"notification_type":"social_link","user_id":"` + userID + `"}}`))
	}))
	defer server.Close()

	mailer, err := NewRecoveryMailer(RecoveryMailerConfig{
		Client: newTestClient(t, server.URL, "service-token-value"),
		LinkTemplates: map[recovery.Purpose]string{
			recovery.PurposePasswordReset: "https://app.example.com/reset?token={token}",
			recovery.PurposeVerifyEmail:   "https://app.example.com/verify-email?token={token}",
			recovery.PurposeEmailChange:   "https://app.example.com/confirm-change?token={token}",
			recovery.PurposeSocialLink:    "https://app.example.com/connect/{provider}?token={token}",
		},
	})
	if err != nil {
		t.Fatalf("NewRecoveryMailer: %v", err)
	}

	err = mailer.Send(context.Background(), recovery.Message{
		To:       "owner@example.com",
		Subject:  kindSocialLink,
		Body:     "\n\n    " + token + "\n",
		UserID:   parseID(t, userID),
		Provider: "github",
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	url := stringOf(seen["url"])
	if !strings.Contains(url, "/connect/github") || !strings.Contains(url, "token="+token) {
		t.Errorf("url = %q, want the configured connect screen for github carrying the token", url)
	}
	if got := stringOf(seen["provider"]); got != "github" {
		t.Errorf("provider = %q, want github", got)
	}
}

// TestASocialLinkSendCarriesTheProviderAndItsLink holds the two facts courier's
// social_link notifier requires beyond the recipient: the link a reader follows
// and the provider whose identity is being connected. Both are checked before
// the wire, because a social_link body missing either is a 422 from courier and
// a user who clicked a mail that could not say what it was about.
func parseID(t *testing.T, raw string) id.UUID {
	t.Helper()
	parsed, err := id.Parse(raw)
	if err != nil {
		t.Fatalf("Parse(%q): %v", raw, err)
	}
	return parsed
}

func TestASocialLinkSendCarriesTheProviderAndItsLink(t *testing.T) {
	const userID = "6f5d4c3b-2a19-4e8f-9c07-1b2d3e4f5061"
	const link = "https://app.example.com/connect/github?token=abc"

	var seen map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&seen)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"status":"accepted","message_id":"m","event_id":"e",` +
			`"notification_type":"social_link","user_id":"` + userID + `"}}`))
	}))
	defer server.Close()

	client := newTestClient(t, server.URL, "service-token-value")
	if _, err := client.SendMessage(context.Background(), MessageRequest{
		Type:     TypeSocialLink,
		UserID:   userID,
		To:       "kaka@example.com",
		URL:      link,
		Provider: "github",
	}); err != nil {
		t.Fatalf("a complete social_link send: %v", err)
	}
	if got := stringOf(seen["type"]); got != TypeSocialLink {
		t.Errorf("type = %q, want %q", got, TypeSocialLink)
	}
	if got := stringOf(seen["provider"]); got != "github" {
		t.Errorf("provider = %q, want %q; courier's social_link template names it in both bodies", got, "github")
	}
	if got := stringOf(seen["url"]); got != link {
		t.Errorf("url = %q, want %q", got, link)
	}

	cases := []struct {
		name    string
		request MessageRequest
	}{
		{
			name: "no provider",
			request: MessageRequest{
				Type: TypeSocialLink, UserID: userID, To: "kaka@example.com", URL: link,
			},
		},
		{
			name: "no link",
			request: MessageRequest{
				Type: TypeSocialLink, UserID: userID, To: "kaka@example.com", Provider: "github",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls++
				w.WriteHeader(http.StatusOK)
			}))
			defer stub.Close()

			_, err := newTestClient(t, stub.URL, "service-token-value").SendMessage(context.Background(), tc.request)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("SendMessage error = %v, want one matching ErrInvalidRequest", err)
			}
			if calls != 0 {
				t.Errorf("courier was called %d times for a request this client could refuse", calls)
			}
		})
	}
}
