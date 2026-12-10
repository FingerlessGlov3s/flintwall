package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/notify"
)

// fw-notify does both its jobs: a webhook request, as before, and an alarm mail. Each goes to its own
// sender; the control for each is that the other sender wasn't used.
func TestFWNotifyDoesWebhooksAndMail(t *testing.T) {
	hit := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit++; w.WriteHeader(204) }))
	defer srv.Close()
	mails := 0
	mail := func(_ context.Context, d notify.Destination, m notify.Message) error {
		mails++
		if d.Server == "refused.example.net" {
			return errors.New("recipient refused")
		}
		return nil
	}
	out := string(answer(context.Background(), []byte(`{"url":"`+srv.URL+`","method":"GET","timeout":1000000000,"allow-local":true}`), mail))
	if hit != 1 || mails != 0 || !strings.Contains(out, `"status":204`) {
		t.Errorf("webhook: hit %d, mails %d, %s", hit, mails, out)
	}
	// The same webhook without allow-local is refused and never reaches the receiver.
	out = string(answer(context.Background(), []byte(`{"url":"`+srv.URL+`","method":"GET","timeout":1000000000}`), mail))
	if hit != 1 || !strings.Contains(out, "allow-local") {
		t.Errorf("webhook to the box without allow-local: hit %d, %s", hit, out)
	}
	out = string(answer(context.Background(), []byte(`{"dest":{"Server":"mail.example.net"},"msg":{"Subject":"s"}}`), mail))
	if hit != 1 || mails != 1 || strings.Contains(out, "error") {
		t.Errorf("mail: hit %d, mails %d, %s", hit, mails, out)
	}
	out = string(answer(context.Background(), []byte(`{"dest":{"Server":"refused.example.net"},"msg":{}}`), mail))
	if !strings.Contains(out, "recipient refused") {
		t.Errorf("a refusal: %s", out)
	}
	if out = string(answer(context.Background(), []byte(`nonsense`), mail)); !strings.Contains(out, "couldn't read") || mails != 2 {
		t.Errorf("nonsense: %s, mails %d", out, mails)
	}
}
