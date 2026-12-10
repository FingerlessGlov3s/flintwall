package notify

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Alarm mail is handed to the helper, which runs as an unprivileged user, and the core
// dials nothing itself. The runner stands for the helper process: it checks what it was given, runs
// the job as fw-notify does, and a dial from the core's own sender would be seen by the counter.
func TestMailGoesThroughTheHelper(t *testing.T) {
	var inHelper int
	real := func(_ context.Context, d Destination, m Message) error {
		inHelper++
		if d.Password != "s3cret" || d.Server != "mail.example.net" || m.Subject != "[ops] x raised" {
			return errors.New("the helper was given " + d.Server + " " + m.Subject)
		}
		return nil
	}
	var seen []byte
	run := func(ctx context.Context, in []byte, limit time.Duration) ([]byte, error) {
		seen = in
		if limit < 30*time.Second {
			t.Errorf("the helper's limit is %s", limit)
		}
		return Handle(ctx, in, real), nil
	}
	n := New(ViaHelper(run, 30*time.Second), func() time.Time { return t0 })
	d := Destination{Name: "ops", Enabled: true, Server: "mail.example.net", Port: 25, Password: "s3cret", From: "fw@example.net", To: []string{"a@example.net"}}
	if err := n.SendNow(context.Background(), d, Message{Subject: "[ops] x raised", Body: "b"}); err != nil {
		t.Fatal(err)
	}
	if inHelper != 1 {
		t.Errorf("sent %d times by the helper", inHelper)
	}
	var j MailJob
	if json.Unmarshal(seen, &j) != nil || j.Dest.To[0] != "a@example.net" {
		t.Errorf("the job: %s", seen)
	}
	// The control: a refusal by the far server is the error the queue sees, so mail still waits and is
	// tried again; a helper that can't run is one too, and nothing is sent by the core meanwhile.
	d.Server = "other.example.net"
	if err := n.SendNow(context.Background(), d, Message{Subject: "[ops] x raised"}); err == nil || !strings.Contains(err.Error(), "other.example.net") {
		t.Errorf("a refusal: %v", err)
	}
	down := New(ViaHelper(func(context.Context, []byte, time.Duration) ([]byte, error) {
		return nil, errors.New("there's no flintwall-notify user")
	}, time.Second), nil)
	if err := down.SendNow(context.Background(), d, Message{}); err == nil || !strings.Contains(err.Error(), "no flintwall-notify user") {
		t.Errorf("no helper: %v", err)
	}
	if got := Handle(context.Background(), []byte("{not json"), real); !strings.Contains(string(got), "couldn't read") || inHelper != 2 {
		t.Errorf("an unreadable job: %s, sent %d", got, inHelper)
	}
}
