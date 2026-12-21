package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTheConnectedAccountWrappersCallTheTwoRoutes(t *testing.T) {
	t.Parallel()

	const linkID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"connected_accounts":[{"id":"` + linkID +
				`","provider":"google","created_at":"2026-11-03T09:14:02Z"}]}`))
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(server.Close)

	c := newTestClient(t, server.URL, fakeSessionToken)
	links, err := c.ListConnectedAccounts(context.Background())
	if err != nil {
		t.Fatalf("ListConnectedAccounts: %v", err)
	}
	if len(links) != 1 || links[0].Provider != "google" {
		t.Fatalf("ListConnectedAccounts = %+v, want one google link", links)
	}
	if links[0].ID != uuidOf(linkID) {
		t.Errorf("link id = %s, want %s", links[0].ID, linkID)
	}

	if err := c.DeleteConnectedAccount(context.Background(), uuidOf(linkID)); err != nil {
		t.Fatalf("DeleteConnectedAccount: %v", err)
	}

	want := []string{
		http.MethodGet + " /v1/connected-accounts",
		http.MethodDelete + " /v1/connected-accounts/" + linkID,
	}
	if len(seen) != len(want) {
		t.Fatalf("requests = %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, seen[i], want[i])
		}
	}
}

func TestAnEmptyConnectedAccountListIsAnEmptySlice(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"connected_accounts":[]}`))
	}))
	t.Cleanup(server.Close)

	c := newTestClient(t, server.URL, fakeSessionToken)
	links, err := c.ListConnectedAccounts(context.Background())
	if err != nil {
		t.Fatalf("ListConnectedAccounts: %v", err)
	}
	if links == nil {
		t.Error("an empty list came back as nil, want a non-nil empty slice")
	}
	if len(links) != 0 {
		t.Errorf("an empty list carried %d entries", len(links))
	}
}
