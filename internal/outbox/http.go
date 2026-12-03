package outbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HTTPPublisher posts each envelope to a service webhook. It exists for
// consumers that are not on the message bus (Boax revokes tunnel bindings when
// identity revokes a service principal).
type HTTPPublisher struct {
	url    string
	token  string
	client *http.Client
}

func NewHTTPPublisher(url, token string) *HTTPPublisher {
	return &HTTPPublisher{url: url, token: token, client: &http.Client{Timeout: 10 * time.Second}}
}

func (p *HTTPPublisher) Close() error { return nil }

func (p *HTTPPublisher) Publish(ctx context.Context, e Envelope) error {
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}
