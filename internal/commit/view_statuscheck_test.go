package commit_test

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

const checkedPath = "/test/checked"

var checkedObject = schema.Object{
	Path: checkedPath, Title: "Checked", Help: "A row whose status is held to its declared types.", Kind: schema.Collection, Key: "name",
	Fields: []schema.Field{{Name: "name", Type: schema.Label, Required: true, Impact: schema.Live, Group: "General", Help: "Name."}},
	Status: []schema.StatusField{
		{Name: "rx-bytes", Type: schema.Counter("bytes"), Help: "Bytes received."},
		{Name: "state", Type: schema.State(schema.StateValue{Value: "up", Tone: schema.ToneOK}, schema.StateValue{Value: "down", Tone: schema.ToneError}), Help: "State."},
		{Name: "last-seen", Type: schema.Time, Help: "When."},
		{Name: "address", Type: schema.IP, Help: "Address."},
	},
}

// checkedSub is a subsystem whose status the test chooses.
type checkedSub struct{ status map[string]any }

func (checkedSub) Name() string                                      { return "checked" }
func (checkedSub) DependsOn() []string                               { return nil }
func (checkedSub) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (checkedSub) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (checkedSub) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (checkedSub) Check(context.Context, []recon.Op) error           { return nil }
func (checkedSub) Apply(context.Context, []recon.Op) error           { return nil }
func (checkedSub) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (checkedSub) StatusPaths() []string                             { return []string{checkedPath} }
func (s checkedSub) Status(context.Context, schema.EffRow) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range s.status {
		out[k] = v
	}
	return out, nil
}

func checkedBox(t *testing.T, status map[string]any) (*testbox.Box, commit.Actor, *bytes.Buffer) {
	logs := &bytes.Buffer{}
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&checkedObject}, Subsystems: []recon.Subsystem{checkedSub{status}}},
		func(o *commit.Options) { o.Log = slog.New(slog.NewTextHandler(logs, nil)) })
	a := b.Session("root")
	c := b.Candidate(a)
	b.Add(a, c, checkedPath, F{"name": "one"})
	b.MustApply(a, c)
	return b, a, logs
}

// A producer's value that does not fit its declared type is removed, named in status-faults, and
// logged once for two reads, in a single read and in a listing, for both address families. The
// positive control is a row that is all good: it has no status-faults key.
func TestStatusValueHeldToItsDeclaredType(t *testing.T) {
	good := map[string]any{"rx-bytes": uint64(12), "state": "up", "last-seen": "2026-11-24T10:00:00Z", "address": "2001:db8::1"}
	b, a, logs := checkedBox(t, good)
	st, err := b.Engine.RowStatus(bg, a, checkedPath, "one")
	if err != nil {
		t.Fatal(err)
	}
	if _, has := st["status-faults"]; has || !reflect.DeepEqual(st, good) {
		t.Fatalf("a fully good row: %v", st)
	}
	if logs.Len() != 0 {
		t.Errorf("a good row logged: %s", logs)
	}

	bad := map[string]any{"rx-bytes": "12 MB", "state": "up", "last-seen": "yesterday", "address": "not an address", "undeclared": 1}
	b, a, logs = checkedBox(t, bad)
	for i := 0; i < 2; i++ {
		st, err = b.Engine.RowStatus(bg, a, checkedPath, "one")
		if err != nil {
			t.Fatal(err)
		}
		if _, has := st["rx-bytes"]; has || st["state"] != "up" {
			t.Errorf("the wrong value stays, or the good one went: %v", st)
		}
		faults, _ := st["status-faults"].([]string)
		if !reflect.DeepEqual(faults, []string{"address", "last-seen", "rx-bytes", "undeclared"}) {
			t.Errorf("status-faults = %v", st["status-faults"])
		}
	}
	rows, err := b.Engine.StatusRows(bg, a, checkedPath)
	if err != nil || len(rows) != 1 || len(rows[0].Faults) != 4 || rows[0].Status["state"] != "up" {
		t.Errorf("listing: %v %v", rows, err)
	}
	if n := strings.Count(logs.String(), "does not fit"); n != 4 {
		t.Errorf("%d log lines for two reads and a listing of four faults, want 4 (once each):\n%s", n, logs)
	}
	if strings.Contains(logs.String(), "12 MB") {
		t.Errorf("the log quotes the value: %s", logs)
	}
	// The older text forms a producer still sends are brought to the type, not refused (A-3548): an
	// uncanonical IPv6 address, a time with an offset, and a time that is not known, which is left out.
	b, a, logs = checkedBox(t, map[string]any{"rx-bytes": "7", "address": "2001:DB8::1", "last-seen": "2026-11-24T11:00:00+01:00", "state": ""})
	st, err = b.Engine.RowStatus(bg, a, checkedPath, "one")
	if err != nil || st["address"] != "2001:db8::1" || st["last-seen"] != "2026-11-24T10:00:00Z" || st["rx-bytes"] != int64(7) {
		t.Errorf("normalised: %v %v", st, err)
	}
	if _, has := st["state"]; has || st["status-faults"] != nil || logs.Len() != 0 {
		t.Errorf("an empty state is left out and nothing is a fault: %v %s", st, logs)
	}
	// IPv4 in the same field is a good value as well as IPv6 (control for the uncanonical refusal).
	b, a, _ = checkedBox(t, map[string]any{"address": "192.0.2.1"})
	if st, _ := b.Engine.RowStatus(bg, a, checkedPath, "one"); st["address"] != "192.0.2.1" || st["status-faults"] != nil {
		t.Errorf("a good IPv4 address: %v", st)
	}
}

// The core's own producers are held to their declared types on the path a client reads: a user's
// status (the accounts subsystem, the TOTP and password records) and the session table, each with an
// IPv4 and an IPv6 source. A producer that sent a wrong kind would show in status-faults.
func TestCoreStatusFitsItsDeclaredTypes(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addUser(t, b, root, "olga", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	got, err := b.Engine.StatusRows(bg, root, "/system/user")
	if err != nil || len(got) == 0 {
		t.Fatalf("users: %v %v", got, err)
	}
	for _, g := range got {
		if g.Err != nil || len(g.Faults) != 0 {
			t.Errorf("user %s: faults %v, err %v, status %v", g.ID, g.Faults, g.Err, g.Status)
		}
		if _, ok := g.Status["password-changed"]; !ok && g.ID != "" && g.Status["password"] == true {
			t.Logf("user %s has a password and no password-changed yet", g.ID)
		}
	}
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10", "", "not an address"} {
		if _, err := b.Engine.NewSessionWith(root, commit.SessionOptions{Via: "web", Source: src}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := b.Engine.ViewRows(bg, root, system.SessionPath, nil)
	if err != nil || len(rows) < 4 {
		t.Fatalf("sessions: %v %v", rows, err)
	}
	addrs := map[any]bool{}
	for _, r := range rows {
		if f, has := r["status-faults"]; has {
			t.Errorf("session row %v: faults %v", r["id"], f)
		}
		addrs[r["address"]] = true
	}
	// The two real addresses are shown, in both families; a source that is no address is left out, not sent as text.
	if !addrs["192.0.2.10"] || !addrs["2001:db8:1::10"] || addrs["not an address"] || addrs[""] {
		t.Errorf("addresses: %v", addrs)
	}
}
