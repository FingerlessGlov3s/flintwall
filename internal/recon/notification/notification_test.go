package notification

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/notify"
	"flintwall.org/flintwall/internal/recon"
)

type secrets map[string]string

func (s secrets) Get(ref string) ([]byte, error) {
	if v, ok := s[ref]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("no such secret")
}

type sent struct {
	d notify.Destination
	m notify.Message
}

func build(t *testing.T, sec secrets, fail error) (*Subsystem, *[]sent) {
	var got []sent
	n := notify.New(func(_ context.Context, d notify.Destination, m notify.Message) error {
		if fail != nil {
			return fail
		}
		got = append(got, sent{d, m})
		return nil
	}, nil)
	return New(n, sec), &got
}

func dst(name string, on bool, ref string) notify.Destination {
	return notify.Destination{Name: name, Enabled: on, Server: "mail.example.net", Port: 587, Security: "starttls", CheckCert: true, From: "box@example.net",
		To: []string{"ops@example.net"}, MinSeverity: "warning", Digest: time.Minute, PasswordRef: ref}
}

func TestApplyResolvesThePasswordAndTestSendsWithIt(t *testing.T) {
	s, got := build(t, secrets{"@secret:p1": "hunter2hunter2"}, nil)
	ds := []notify.Destination{dst("ops", true, "@secret:p1"), dst("off", false, "")}
	ops := s.Plan(ds, nil)
	if len(ops) != 1 {
		t.Fatalf("%v", ops)
	}
	// The plan holds the reference; no password is in what a preview shows.
	if strings.Contains(ops[0].Detail, "hunter2") {
		t.Error("the preview holds the password")
	}
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	res, err := s.Action(context.Background(), "", "test", nil, "", map[string]any{})
	if err != nil || res["ops"] != "sent" || len(*got) != 1 || (*got)[0].d.Password != "hunter2hunter2" || !strings.Contains((*got)[0].m.Subject, "[ops] test") {
		t.Fatalf("%v %v %+v", res, err, *got)
	}
	if _, listed := res["off"]; listed {
		t.Error("a disabled destination was tested")
	}
	// A destination by name that is not there, or is disabled, is said.
	for _, n := range []string{"nope", "off"} {
		_, err := s.Action(context.Background(), "", "test", nil, "", map[string]any{"name": n})
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != "name" || ae.Code != "E-NOTIFY-4" {
			t.Errorf("destination %q: %#v", n, err)
		}
	}
	// With none enabled at all it is the state of the box that refuses, not an argument.
	empty, _ := build(t, nil, nil)
	_, err = empty.Action(context.Background(), "", "test", nil, "", nil)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-NOTIFY-5" {
		t.Errorf("none enabled: %#v", err)
	}
	if _, err := s.Action(context.Background(), "", "nonsense", nil, "", nil); !errors.Is(err, recon.ErrNoAction) {
		t.Errorf("%v", err)
	}
	// The same plan again is no change.
	a, _ := s.Actual(context.Background())
	if ops := s.Plan(ds, a); len(ops) != 0 {
		t.Errorf("a second plan: %v", ops)
	}
	if d := s.Verify(context.Background(), ds); len(d) != 0 {
		t.Errorf("%v", d)
	}
}

func TestAPasswordThatCannotBeReadFailsTheApply(t *testing.T) {
	s, _ := build(t, secrets{}, nil)
	ds := []notify.Destination{dst("ops", true, "@secret:gone")}
	if err := s.Apply(context.Background(), s.Plan(ds, nil)); err == nil || !strings.Contains(err.Error(), "ops") {
		t.Errorf("%v", err)
	}
	// Control: with no password set there is nothing to read.
	if err := s.Apply(context.Background(), s.Plan([]notify.Destination{dst("ops", true, "")}, nil)); err != nil {
		t.Errorf("%v", err)
	}
}

func TestTestReportsAFailureAndStatusShowsIt(t *testing.T) {
	s, _ := build(t, nil, errors.New("connection refused"))
	ds := []notify.Destination{dst("ops", true, "")}
	if err := s.Apply(context.Background(), s.Plan(ds, nil)); err != nil {
		t.Fatal(err)
	}
	res, err := s.Action(context.Background(), "", "test", nil, "", nil)
	if err != nil || !strings.HasPrefix(res["ops"].(string), "failed: connection refused") {
		t.Errorf("%v %v", res, err)
	}
	// An event queues and fails, and the status says why.
	s.N.Add(notify.Event{Kind: "x", Severity: "error", Source: "disk", Raised: true, Time: time.Now().Add(-time.Hour)})
	s.N.Flush(context.Background())
	st := s.statusFor("ops")
	if st["queued"] != 1 || !strings.Contains(st["last-error"].(string), "connection refused") || st["last-sent"] != "" {
		t.Errorf("%v", st)
	}
	// Control: a destination nothing was queued for is empty.
	if st := s.statusFor("other"); st["queued"] != 0 || st["last-error"] != "" {
		t.Errorf("%v", st)
	}
}
