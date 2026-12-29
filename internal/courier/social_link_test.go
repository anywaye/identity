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

// TestTheSocialLinkURLPrefersAValidStartOrigin pins the rule that a social-link
// proof opens the /connect screen on the origin the sign-in actually started on:
// the configured SOCIAL_LINK_TEMPLATE is only the fallback, for flows with no
// validated origin or one that fails the bare-origin check.
func TestTheSocialLinkURLPrefersAValidStartOrigin(t *testing.T) {
	const userID = "6f5d4c3b-2a19-4e8f-9c07-1b2d3e4f5061"
	const token = "the-mailed-token"
	const configuredTemplate = "https://app.example.com/connect/{provider}?token={token}"

	cases := []struct {
		name     string
		origin   string
		provider string
		want     string
	}{
		{
			name: "kawibot google", origin: "https://kawibot.com", provider: "google",
			want: "https://kawibot.com/connect/google?token=" + token,
		},
		{
			name: "anywaye github with one trailing slash", origin: "https://anywaye.com/", provider: "github",
			want: "https://anywaye.com/connect/github?token=" + token,
		},
		{
			name: "a local origin with a port", origin: "http://localhost:3997", provider: "google",
			want: "http://localhost:3997/connect/google?token=" + token,
		},
		{
			name: "a provider that needs path escaping", origin: "https://kawibot.com", provider: "a/b c",
			want: "https://kawibot.com/connect/a%2Fb%20c?token=" + token,
		},
		{
			name: "empty origin uses the configured template", origin: "", provider: "github",
			want: "https://app.example.com/connect/github?token=" + token,
		},
		{
			name: "a path is not a bare origin", origin: "https://kawibot.com/other", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "a query is not a bare origin", origin: "https://kawibot.com?x=1", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "an empty query marker is not a bare origin", origin: "https://kawibot.com?", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "a fragment is not a bare origin", origin: "https://kawibot.com#frag", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "userinfo is not a bare origin", origin: "https://user@kawibot.com", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "a non-http scheme is refused", origin: "ftp://kawibot.com", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "a javascript scheme is refused", origin: "javascript:alert(1)", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "no host is refused", origin: "https://", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "two trailing slashes are refused", origin: "https://kawibot.com//", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "leading whitespace is refused", origin: " https://kawibot.com", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
		{
			name: "an unparseable value is refused", origin: "not-a-url", provider: "google",
			want: "https://app.example.com/connect/google?token=" + token,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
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
					recovery.PurposeSocialLink:    configuredTemplate,
				},
			})
			if err != nil {
				t.Fatalf("NewRecoveryMailer: %v", err)
			}

			err = mailer.Send(context.Background(), recovery.Message{
				To: "owner@example.com", Subject: kindSocialLink,
				Body: "\n\n    " + token + "\n", UserID: parseID(t, userID),
				Provider: tc.provider, Origin: tc.origin,
			})
			if err != nil {
				t.Fatalf("Send: %v", err)
			}
			if got := stringOf(seen["url"]); got != tc.want {
				t.Errorf("url = %q, want %q", got, tc.want)
			}
			if got := stringOf(seen["provider"]); got != tc.provider {
				t.Errorf("provider = %q, want %q", got, tc.provider)
			}
		})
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
