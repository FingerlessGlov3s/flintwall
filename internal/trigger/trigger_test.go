package trigger

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func f(v float64) *float64 { return &v }

// world is the status the evaluator reads, changed by each test.
type world map[string]Reading

func (w world) read(c Condition) Reading { return w[c.ID] }

func pppoe() Trigger {
	return Trigger{Name: "backup", ClearAfter: 60 * time.Second, BootGrace: 60 * time.Second, MaxChangesPerHour: 20,
		Conditions: []Condition{{ID: "ppp", Object: "/interface/pppoe-client/wan0", State: "!connected"}}}
}

func TestBootGraceAndNoFiringForWhatWasTrueAtBoot(t *testing.T) {
	ev := New(t0)
	w := world{"ppp": {Value: "disconnected"}}
	tr := pppoe()
	if ch := ev.Step(tr, w.read, t0.Add(30*time.Second)); len(ch) != 0 || ev.Status("backup", t0).State != Unknown {
		t.Fatalf("within boot-grace: %v", ch)
	}
	ch := ev.Step(tr, w.read, t0.Add(61*time.Second))
	if len(ch) != 1 || ch[0].To != Active || ch[0].Fire != "" || !ev.IsActive("backup") {
		t.Fatalf("after boot-grace, a state true at boot: %+v", ch)
	}
	// fire-at-boot is the control.
	ev2 := New(t0)
	tr.FireAtBoot = true
	if ch := ev2.Step(tr, w.read, t0.Add(61*time.Second)); len(ch) != 1 || ch[0].Fire != "on-activate" {
		t.Fatalf("fire-at-boot: %+v", ch)
	}
}

func TestActivateAndClearAfter(t *testing.T) {
	ev := New(t0)
	tr := pppoe()
	tr.BootGrace, tr.ActivateAfter = 0, 10*time.Second
	w := world{"ppp": {Value: "connected"}}
	ev.Step(tr, w.read, t0)
	w["ppp"] = Reading{Value: "Disconnected"} // not case sensitive
	if ch := ev.Step(tr, w.read, t0.Add(time.Second)); len(ch) != 0 || ev.Status("backup", t0).State != PendingActivate {
		t.Fatal("activated before activate-after")
	}
	// A flap shorter than activate-after fires nothing: the control for the hold.
	w["ppp"] = Reading{Value: "connected"}
	if ch := ev.Step(tr, w.read, t0.Add(5*time.Second)); len(ch) != 0 || ev.Status("backup", t0).State != Clear {
		t.Fatal("a short flap left it pending")
	}
	w["ppp"] = Reading{Value: "disconnected"}
	ev.Step(tr, w.read, t0.Add(6*time.Second))
	ch := ev.Step(tr, w.read, t0.Add(16*time.Second))
	if len(ch) != 1 || ch[0].Fire != "on-activate" {
		t.Fatalf("after activate-after: %+v", ch)
	}
	w["ppp"] = Reading{Value: "connected"}
	ev.Step(tr, w.read, t0.Add(20*time.Second))
	if ch := ev.Step(tr, w.read, t0.Add(79*time.Second)); len(ch) != 0 || !ev.IsActive("backup") {
		t.Fatal("cleared before clear-after, or let go of its holds while pending clear")
	}
	if ch := ev.Step(tr, w.read, t0.Add(80*time.Second)); len(ch) != 1 || ch[0].Fire != "on-clear" {
		t.Fatalf("clear-after: %+v", ch)
	}
}

func TestAbsentObject(t *testing.T) {
	ev := New(t0)
	tr := pppoe()
	tr.BootGrace = 0
	tr.Conditions = append(tr.Conditions, Condition{ID: "age", Object: "/interface/wireguard/peer/p1", Field: "last-handshake", Above: f(180)})
	tr.MatchAll = false
	w := world{"ppp": {Absent: true}, "age": {Absent: true}}
	ch := ev.Step(tr, w.read, t0)
	if len(ch) != 1 || ch[0].To != Active || !strings.Contains(ch[0].Reason, "ppp") || strings.Contains(ch[0].Reason, "age") {
		t.Fatalf("an absent PPP interface is !connected, and an absent field isn't above anything: %+v", ch)
	}
}

func TestHysteresis(t *testing.T) {
	ev := New(t0)
	tr := Trigger{Name: "loss", MaxChangesPerHour: 100,
		Conditions: []Condition{{ID: "loss", Object: "/routing/check/isp", Field: "loss", Above: f(20), ClearAbove: f(5)}}}
	w := world{"loss": {Value: "0"}}
	ev.Step(tr, w.read, t0)
	steps := []struct {
		v    string
		want bool
	}{{"25", true}, {"15", true}, {"6", true}, {"4", false}, {"15", false}, {"21", true}}
	for i, s := range steps {
		w["loss"] = Reading{Value: s.v}
		ev.Step(tr, w.read, t0.Add(time.Duration(i+1)*time.Second))
		if ev.IsActive("loss") != s.want {
			t.Fatalf("loss %s: active %v, want %v", s.v, !s.want, s.want)
		}
	}
	// Without clear-above, the same line both ways: the control.
	ev = New(t0)
	tr.Conditions[0].ClearAbove = nil
	w["loss"] = Reading{Value: "25"}
	ev.Step(tr, w.read, t0)
	w["loss"] = Reading{Value: "15"}
	ev.Step(tr, w.read, t0.Add(time.Second))
	if ev.IsActive("loss") {
		t.Fatal("without clear-above, 15 is under 20 and clears")
	}
	// Durations count as seconds: a handshake's age.
	if !match(Condition{Above: f(180)}, Reading{Value: "3m5s"}, false) || match(Condition{Above: f(180)}, Reading{Value: "2m"}, false) {
		t.Fatal("durations")
	}
}

func TestMaxChangesPerHour(t *testing.T) {
	ev := New(t0)
	tr := pppoe()
	tr.BootGrace, tr.ClearAfter, tr.MaxChangesPerHour = 0, 0, 3
	w := world{"ppp": {Value: "connected"}}
	ev.Step(tr, w.read, t0)
	now := t0
	var held []Change
	for i := 0; i < 6; i++ {
		now = now.Add(time.Minute)
		if i%2 == 0 {
			w["ppp"] = Reading{Value: "down"}
		} else {
			w["ppp"] = Reading{Value: "connected"}
		}
		for _, c := range ev.Step(tr, w.read, now) {
			if c.To == HeldByLimit {
				held = append(held, c)
			}
		}
	}
	if len(held) != 1 || ev.Status("backup", now).State != HeldByLimit || !ev.IsActive("backup") {
		t.Fatalf("held: %+v state %s", held, ev.Status("backup", now).State)
	}
	// An hour on, the window has room: it follows its conditions again.
	w["ppp"] = Reading{Value: "connected"}
	ev.Step(tr, w.read, now.Add(time.Hour))
	if ev.IsActive("backup") {
		t.Fatal("still held after an hour")
	}
}

func TestDisabledTriggerHoldsNothing(t *testing.T) {
	ev := New(t0)
	tr := pppoe()
	tr.BootGrace = 0
	w := world{"ppp": {Value: "down"}}
	ev.Step(tr, w.read, t0)
	tr.Disabled = true
	ch := ev.Step(tr, w.read, t0.Add(time.Second))
	if len(ch) != 1 || ch[0].Fire != "" || ev.IsActive("backup") {
		t.Fatalf("disable: %+v", ch)
	}
}

func TestCyclesAndOpposedHolds(t *testing.T) {
	holds := []Hold{{Trigger: "a", Object: "/firewall/rule/r1"}, {Trigger: "b", Object: "/routing/check/c1"}}
	watches := []Watch{{Trigger: "b", Object: "/firewall/rule/r1"}, {Trigger: "a", Object: "/routing/check/c1"}}
	if got := Cycle(holds, watches); got != "a -> b -> a" {
		t.Fatalf("cycle: %q", got)
	}
	if got := Cycle(holds[:1], watches); got != "" {
		t.Fatalf("no cycle: %q", got)
	}
	if got := Cycle([]Hold{{Trigger: "a", Object: "/x/y"}}, []Watch{{Trigger: "a", Object: "/x/y"}}); got != "a -> a" {
		t.Fatalf("a trigger disabling what it watches: %q", got)
	}
	h := []Hold{{Trigger: "a", Object: "/firewall/rule/r1", Enable: true}, {Trigger: "b", Object: "/firewall/rule/r1"}}
	if len(Opposed(h)) != 1 || len(Opposed(h[:1])) != 0 {
		t.Fatal("opposed holds")
	}
	dis, conflicts := Effective(h, func(string) bool { return true })
	if !dis["/firewall/rule/r1"] || len(conflicts) != 1 {
		t.Fatal("disable wins, and it's flagged")
	}
	dis, _ = Effective(h, func(n string) bool { return n == "a" })
	if dis["/firewall/rule/r1"] {
		t.Fatal("only a is active, and it enables")
	}
}

func TestWebhookBodyEscaping(t *testing.T) {
	fl := Fields{Identity: `fw"1`, Trigger: "backup", State: "active", Time: t0, Conditions: `state="down" & more`}
	j := Body(`{"text":"{identity}: {conditions}"}`, "application/json", fl)
	var v map[string]string
	if err := json.Unmarshal([]byte(j), &v); err != nil || v["text"] != `fw"1: state="down" & more` {
		t.Fatalf("JSON body %q: %v", j, err)
	}
	form := Body("text={conditions}&who={identity}", "application/x-www-form-urlencoded", fl)
	q, err := url.ParseQuery(form)
	if err != nil || q.Get("text") != `state="down" & more` || q.Get("who") != `fw"1` {
		t.Fatalf("form body %q", form)
	}
	if got := Body("{identity} {unknown}", "text/plain", fl); got != `fw"1 {unknown}` {
		t.Fatalf("plain body %q", got)
	}
	if err := json.Unmarshal([]byte(Body("", "", fl)), &v); err != nil || v["trigger"] != "backup" {
		t.Fatal("default body")
	}
}

func TestWebhookSignature(t *testing.T) {
	secret := []byte("s3cret")
	sig := Sign(secret, t0, "body")
	ts := strconv.FormatInt(t0.Unix(), 10)
	if err := Verify(secret, ts, sig, "body", t0.Add(time.Minute), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if Verify(secret, ts, sig, "bodY", t0, 5*time.Minute) == nil {
		t.Fatal("a changed body verified")
	}
	if Verify([]byte("other"), ts, sig, "body", t0, 5*time.Minute) == nil {
		t.Fatal("another secret verified")
	}
	if Verify(secret, ts, sig, "body", t0.Add(time.Hour), 5*time.Minute) == nil {
		t.Fatal("a replay an hour later verified")
	}
}

// A queue file a power cut left torn (empty, cut short, or garbage) doesn't stop the queue
// opening, which would stop the trigger subsystem being built and the daemon applying any config.
// It is set aside, whole, for someone to read, the queue starts empty, and Broken says so for an
// alarm. The control is a whole file, which loads its deliveries and isn't broken.
func TestQueueSetsATornFileAside(t *testing.T) {
	good := filepath.Join(t.TempDir(), "q.json")
	q, err := OpenQueue(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Add(Delivery{ID: "1", Trigger: "a", Created: t0, Deadline: t0.Add(time.Hour), Next: t0}); err != nil {
		t.Fatal(err)
	}
	whole, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	if q2, err := OpenQueue(good); err != nil || q2.Pending("") != 1 || q2.Broken() != "" {
		t.Fatalf("control: a whole file: %v pending %d broken %q", err, q2.Pending(""), q2.Broken())
	}
	for name, torn := range map[string][]byte{"empty": {}, "cut short": whole[:len(whole)/2], "garbage": []byte("\x00\x00\x00\x00")} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "webhook-queue.json")
			if err := os.WriteFile(p, torn, 0o600); err != nil {
				t.Fatal(err)
			}
			q, err := OpenQueue(p)
			if err != nil {
				t.Fatalf("a torn queue file stops the queue opening: %v", err)
			}
			if q.Pending("") != 0 {
				t.Errorf("pending %d from a torn file", q.Pending(""))
			}
			if q.Broken() == "" {
				t.Error("nothing says the queue was lost")
			}
			names, _ := filepath.Glob(filepath.Join(dir, "webhook-queue.json.broken-*"))
			if len(names) != 1 {
				t.Fatalf("the torn file wasn't set aside: %v", names)
			}
			if b, _ := os.ReadFile(names[0]); string(b) != string(torn) {
				t.Errorf("the set-aside file isn't what was there: %q", b)
			}
			if !strings.Contains(q.Broken(), filepath.Base(names[0])) {
				t.Errorf("the alarm text doesn't name the set-aside file: %q", q.Broken())
			}
			// The queue works from empty, and its next save is a whole file.
			if err := q.Add(Delivery{ID: "2", Trigger: "b", Created: t0, Deadline: t0.Add(time.Hour), Next: t0}); err != nil {
				t.Fatal(err)
			}
			if q2, err := OpenQueue(p); err != nil || q2.Pending("") != 1 || q2.Broken() != "" {
				t.Errorf("after a save: %v pending %d broken %q", err, q2.Pending(""), q2.Broken())
			}
		})
	}
}

// The queue is written as every other state file: a temporary name in the same directory,
// synced, renamed, and the directory synced: store.WriteAtomic, whose own tests cover its steps.
// Here, a write that dies before its rename leaves the old queue whole and reports the failure, the
// next write gives the new queue, and no temporary file is left behind.
func TestQueueSaveIsOldOrNew(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "webhook-queue.json")
	q, err := OpenQueue(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Add(Delivery{ID: "1", Trigger: "a", Created: t0, Deadline: t0.Add(time.Hour), Next: t0}); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(p)
	real := writeFile
	t.Cleanup(func() { writeFile = real })
	crash := errors.New("power cut")
	writeFile = func(path string, data []byte, perm os.FileMode) error {
		if filepath.Dir(path) != dir {
			t.Errorf("the queue is written outside its directory: %s", path)
		}
		return crash // dies before the rename: nothing reported written
	}
	if err := q.Add(Delivery{ID: "2", Trigger: "a", Created: t0, Deadline: t0.Add(time.Hour), Next: t0}); !errors.Is(err, crash) {
		t.Fatalf("a failed write isn't reported: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != string(old) {
		t.Errorf("a crash before the rename changed the file: %s", b)
	}
	writeFile = real
	if err := q.Add(Delivery{ID: "3", Trigger: "a", Created: t0, Deadline: t0.Add(time.Hour), Next: t0}); err != nil {
		t.Fatal(err)
	}
	// The delivery whose queueing was reported failed isn't in the queue either, in memory or on disk.
	if q.Pending("") != 2 {
		t.Errorf("in memory: %d deliveries, want 1 and 3", q.Pending(""))
	}
	if q2, err := OpenQueue(p); err != nil || q2.Pending("") != 2 {
		t.Fatalf("the new queue: %v %d", err, q2.Pending(""))
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "webhook-queue.json" {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

func TestQueueSurvivesARestartAndKeepsOrder(t *testing.T) {
	p := filepath.Join(t.TempDir(), "q.json")
	q, err := OpenQueue(p)
	if err != nil {
		t.Fatal(err)
	}
	for i, tr := range []string{"a", "a", "b"} {
		q.Add(Delivery{ID: string(rune('1' + i)), Trigger: tr, Created: t0, Deadline: t0.Add(time.Hour), Next: t0})
	}
	q2, err := OpenQueue(p)
	if err != nil || q2.Pending("") != 3 {
		t.Fatalf("after reopening: %d %v", q2.Pending(""), err)
	}
	due, _, _ := q2.Due(t0)
	if len(due) != 2 || due[0].ID != "1" || due[1].ID != "3" {
		t.Fatalf("one at a time per trigger: %+v", due)
	}
	q2.Done("1", false, "connection refused", t0)
	due, _, _ = q2.Due(t0.Add(5 * time.Second))
	if len(due) != 1 || due[0].ID != "3" {
		t.Fatalf("a failed delivery holds its trigger's next back until its retry: %+v", due)
	}
	due, _, _ = q2.Due(t0.Add(10 * time.Second))
	if len(due) != 2 || due[0].ID != "1" || due[0].Attempts != 1 {
		t.Fatalf("the retry, with the same id: %+v", due)
	}
	_, expired, _ := q2.Due(t0.Add(2 * time.Hour))
	if len(expired) != 1 || expired[0].ID != "1" {
		t.Fatalf("retry-for ends a delivery that was tried: %+v", expired)
	}
	if Backoff(1) != 10*time.Second || Backoff(3) != 40*time.Second || Backoff(30) != 10*time.Minute {
		t.Fatal("backoff")
	}
}
