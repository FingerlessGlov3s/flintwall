package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/notify"
)

// Alarm mail leaves through the helper, never from the core's own root process. Two
// checks: the notifier the daemon makes hands a message to the runner (the helper) and to nothing
// else, and the daemon's wiring uses that notifier and not the notification subsystem's built-in
// SMTP sender, which is for tests. The control is the runner's own error coming back, so mail with no
// helper waits in the queue instead of going out.
func TestAlarmMailLeavesThroughTheHelper(t *testing.T) {
	var got []byte
	n := mailNotifier(func(_ context.Context, in []byte, _ time.Duration) ([]byte, error) {
		got = in
		return []byte(`{}`), nil
	}, "", slog.Default())
	d := notify.Destination{Name: "ops", Server: "mail.example.net", Port: 25, From: "fw@example.net", To: []string{"a@example.net"}}
	if err := n.SendNow(context.Background(), d, notify.Message{Subject: "s"}); err != nil || !strings.Contains(string(got), "mail.example.net") {
		t.Errorf("not handed to the helper: %v %s", err, got)
	}
	down := mailNotifier(func(context.Context, []byte, time.Duration) ([]byte, error) { return nil, errors.New("no helper") }, "", slog.Default())
	if err := down.SendNow(context.Background(), d, notify.Message{}); err == nil {
		t.Error("mail went out with no helper")
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`notifyrecon\.New\(nil\b`).Match(src) || !strings.Contains(string(src), "notifyrecon.New(mailNotifier(") {
		t.Error("the daemon makes the notification subsystem with the built-in sender, which dials from the core")
	}
}
