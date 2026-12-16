//go:build ci_env

// This assertion needs a broker with NO JetStream stream on a database nobody
// else is draining. On a shared compute the compose network's nats host and the
// live dev service's own publisher consume the row before this test can see the
// refusal, so published_at is set and last_error stays empty for reasons that
// have nothing to do with the app. It belongs to the CI-only environment tier
// alongside compose boot and SIGTERM. The assertion is unchanged.
package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/anywaye/identity/internal/config"
	"github.com/anywaye/identity/internal/outbox"
	"github.com/anywaye/identity/internal/platform/dbtest"
	"github.com/anywaye/identity/internal/platform/id"
)

func TestNewAppWithNATSURLButNoStreamLeavesTheRowUnpublished(t *testing.T) {
	dsn := testDatabaseURL(t)
	broker := startNATS(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := withSignupKey(config.Config{Port: "0", LogLevel: "error", DatabaseURL: dsn, NATSURL: broker})
	a, err := newApp(ctx, cfg, discardLogger())
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	defer a.Close()

	if a.outboxPublisher == nil {
		t.Fatal("no publisher was built with NATS_URL set")
	}

	pool := dbtest.Pool(t)
	e, err := outbox.NewUserCreated(time.Now(), id.MustNew(), "nobody@example.com", "")
	if err != nil {
		t.Fatalf("building the envelope: %v", err)
	}
	envelope, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshaling the envelope: %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO outbox_events (id, type, source, subject, occurred_at, payload, envelope)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		e.ID, e.Type, e.Source, e.Subject, e.Time, e.Data, envelope); err != nil {
		t.Fatalf("inserting the outbox row: %v", err)
	}

	time.Sleep(3 * time.Second)

	var (
		publishedAt *time.Time
		attempts    int
		lastError   *string
	)
	if err := pool.QueryRow(context.Background(),
		`SELECT published_at, attempts, last_error FROM outbox_events WHERE id = $1`,
		e.ID).Scan(&publishedAt, &attempts, &lastError); err != nil {
		t.Fatalf("reading the outbox row: %v", err)
	}
	if publishedAt != nil {
		t.Errorf("published_at = %v, want NULL — a refused publish is not a delivery", *publishedAt)
	}
	if attempts < 1 {
		t.Errorf("attempts = %d, want at least 1 — the loop never tried, so this test proves nothing about the broker", attempts)
	}
	if lastError == nil || *lastError == "" {
		t.Error("last_error is empty; an operator watching attempts climb has nothing to act on")
	}
}
