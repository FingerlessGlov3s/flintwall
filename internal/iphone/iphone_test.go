package iphone

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var errExit = errors.New("exit status 1")

// The tool's own messages, typed from its source (idevicepair.c) and not captured from a real tool on a real phone
// (USB-TETHER-1: when the phone run is made, its outputs belong in this table). Each has the state it must give. The
// table has a success and every refusal, so a classifier that said Paired for all of them, or for none,
// fails.
func TestClassify(t *testing.T) {
	for _, c := range []struct {
		verb, out string
		err       error
		want      State
	}{
		{"validate", "SUCCESS: Validated pairing with device 00008110-001234567890801E\n", nil, Paired},
		{"pair", "SUCCESS: Paired with device 00008110-001234567890801E\n", nil, Paired},
		{"validate", "ERROR: Could not validate with device 0000 because a passcode is set. Please enter the passcode on the device and retry.\n", errExit, Locked},
		{"pair", "ERROR: Please accept the trust dialog on the screen of device 0000, then attempt to pair again.\n", errExit, TrustWait},
		{"pair", "ERROR: Device 0000 said that the user denied the trust dialog.\n", errExit, Denied},
		{"validate", "No device found, is it plugged in?\n", errExit, NoDevice},
		{"validate", "ERROR: Could not validate with device 0000\n", errExit, NotPaired},
		{"validate", "something nobody expected\n", errExit, Failed},
		// a success line with a failing exit is not a success (it is read as a failed check)
		{"validate", "SUCCESS: Validated pairing with device 0000\n", errExit, NotPaired},
		// no failure and no success line is not a pairing either
		{"validate", "\n", nil, Failed},
	} {
		got := Classify(c.verb, c.out, c.err)
		if got.State != c.want {
			t.Errorf("%s %q: %s, want %s", c.verb, c.out, got.State, c.want)
		}
		if got.Message == "" {
			t.Errorf("%q: no message", c.out)
		}
	}
}

// What an operator is shown has no decision, review or test ids in it.
func TestMessagesHaveNoIDs(t *testing.T) {
	for _, out := range []string{"SUCCESS: x", "passcode", "accept the trust dialog", "denied the trust dialog", "No device found", "Could not validate", "odd"} {
		m := Classify("validate", out, errExit).Message
		for _, bad := range []string{"A-3", "D-", "R1", "T-"} {
			if strings.Contains(m, bad) {
				t.Errorf("%q has %q", m, bad)
			}
		}
	}
}

type fakeHost struct {
	installed bool
	running   bool
	log       []string
	answers   map[string][]string // verb -> output per call; the last repeats
	calls     map[string]int
	prepErr   error
}

func (f *fakeHost) Installed() bool { return f.installed }
func (f *fakeHost) Prepare(bus, dev int) error {
	f.log = append(f.log, "prepare")
	return f.prepErr
}
func (f *fakeHost) StartMux(context.Context) error {
	f.running = true
	f.log = append(f.log, "start")
	return nil
}
func (f *fakeHost) StopMux(context.Context) error {
	f.running = false
	f.log = append(f.log, "stop")
	return nil
}
func (f *fakeHost) MuxRunning() bool { return f.running }
func (f *fakeHost) Pair(_ context.Context, verb, _ string) (string, error) {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	a := f.answers[verb]
	i := f.calls[verb]
	f.calls[verb]++
	if i >= len(a) {
		i = len(a) - 1
	}
	out := a[i]
	f.log = append(f.log, verb)
	if strings.HasPrefix(out, "SUCCESS") {
		return out, nil
	}
	return out, errExit
}

func mgr(f *fakeHost) (*Manager, *time.Time) {
	now := time.Unix(1000, 0)
	m := New(f)
	m.Now = func() time.Time { return now }
	m.Settle, m.Poll, m.Wait, m.Reenum = 0, 0, 5*time.Second, 0
	return m, &now
}

var phone = Phone{Port: "1-2", Serial: "S1", Bus: 1, Dev: 4}

func TestCheckPairedStartsFreshAndLeavesItForRelease(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"validate": {"SUCCESS: Validated pairing"}}}
	m, _ := mgr(f)
	r := m.Check(context.Background(), phone)
	if r.State != Paired {
		t.Fatalf("%v", r)
	}
	// an old daemon is stopped (which gives its node back), the node is prepared, a new daemon started, then asked
	if got := strings.Join(f.log, " "); got != "stop prepare start validate" {
		t.Fatalf("order: %s", got)
	}
	if !m.Running() {
		t.Fatal("not running after a check")
	}
	if err := m.Release(context.Background()); err != nil || m.Running() {
		t.Fatalf("release: %v running=%v", err, m.Running())
	}
}

func TestCheckNotPairedIsSaidAndNotRepeated(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"validate": {"ERROR: Could not validate with device 1"}}}
	m, now := mgr(f)
	if !m.NeedsCheck(phone) {
		t.Fatal("a new phone is checked")
	}
	if r := m.Check(context.Background(), phone); r.State != NotPaired {
		t.Fatalf("%v", r)
	}
	*now = now.Add(time.Hour)
	if m.NeedsCheck(phone) {
		t.Fatal("a phone that is not paired is asked again by itself")
	}
	// the control: another plug (another port) is a new phone
	if !m.NeedsCheck(Phone{Port: "1-3", Serial: "S1", Bus: 1, Dev: 5}) {
		t.Fatal("a phone on another port is not checked")
	}
}

func TestLockedIsRetriedAfterAWhile(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"validate": {"ERROR: because a passcode is set"}}}
	m, now := mgr(f)
	m.Check(context.Background(), phone)
	if m.NeedsCheck(phone) {
		t.Fatal("asked again at once")
	}
	*now = now.Add(31 * time.Second)
	if !m.NeedsCheck(phone) {
		t.Fatal("a locked phone is not asked again")
	}
}

func TestNoDeviceIsRetriedWhileTheDaemonLooks(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"validate": {"No device found, is it plugged in?", "No device found, is it plugged in?", "SUCCESS: Validated pairing"}}}
	m, _ := mgr(f)
	if r := m.Check(context.Background(), phone); r.State != Paired {
		t.Fatalf("%v", r)
	}
	if f.calls["validate"] != 3 {
		t.Fatalf("asked %d times", f.calls["validate"])
	}
}

func TestPairWaitsForTrustThenChecks(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{
		"pair":     {"ERROR: Please accept the trust dialog on the screen of device 1", "ERROR: Please accept the trust dialog on the screen of device 1", "SUCCESS: Paired with device 1"},
		"validate": {"SUCCESS: Validated pairing"}}}
	m, _ := mgr(f)
	r := m.Pair(context.Background(), phone)
	if r.State != Paired || f.calls["pair"] != 3 || f.calls["validate"] != 1 {
		t.Fatalf("%v pair=%d validate=%d", r, f.calls["pair"], f.calls["validate"])
	}
}

func TestPairDeniedStopsAtOnce(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"pair": {"ERROR: Device 1 said that the user denied the trust dialog."}}}
	m, _ := mgr(f)
	r := m.Pair(context.Background(), phone)
	if r.State != Denied || f.calls["pair"] != 1 {
		t.Fatalf("%v calls=%d", r, f.calls["pair"])
	}
}

func TestPairTimesOutSayingSo(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"pair": {"ERROR: Please accept the trust dialog on the screen of device 1"}}}
	m, now := mgr(f)
	// the clock moves a second at each look, so the wait runs out
	m.Host = &tickHost{fakeHost: f, now: now}
	r := m.Pair(context.Background(), phone)
	if r.State != TrustWait || !strings.Contains(r.Message, "nobody tapped Trust") {
		t.Fatalf("%v", r)
	}
}

type tickHost struct {
	*fakeHost
	now *time.Time
}

func (h *tickHost) Pair(ctx context.Context, verb, udid string) (string, error) {
	*h.now = h.now.Add(time.Second)
	return h.fakeHost.Pair(ctx, verb, udid)
}

func TestPairedButCheckFails(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"pair": {"SUCCESS: Paired with device 1"}, "validate": {"ERROR: Could not validate"}}}
	m, _ := mgr(f)
	if r := m.Pair(context.Background(), phone); r.State != NotPaired || !strings.Contains(r.Message, "paired, but") {
		t.Fatalf("%v", r)
	}
}

func TestNotInstalledSaysSo(t *testing.T) {
	f := &fakeHost{}
	m, _ := mgr(f)
	if m.NeedsCheck(phone) {
		t.Fatal("asked on an image with no tools")
	}
	if r := m.Pair(context.Background(), phone); r.State != Unavailable {
		t.Fatalf("%v", r)
	}
	if len(f.log) != 0 {
		t.Fatalf("it ran %v", f.log)
	}
}

func TestPrepareFailureIsAnErrorNotASilentSkip(t *testing.T) {
	f := &fakeHost{installed: true, prepErr: errors.New("no node"), answers: map[string][]string{"validate": {"SUCCESS: x"}}}
	m, _ := mgr(f)
	r := m.Check(context.Background(), phone)
	if r.State != Failed || !strings.Contains(r.Message, "no node") || f.running {
		t.Fatalf("%v running=%v", r, f.running)
	}
	if r := m.Check(context.Background(), Phone{Port: "1-2", Serial: "S1"}); r.State != Failed {
		t.Fatalf("no bus number: %v", r)
	}
}

// One look at the phones asks the ones due and stops the service when no phone is left
// waiting for a carrier, after a refusal, after an unplug and with no rows at all. The control is a
// paired phone with no carrier, which keeps it.
func TestStepStopsTheServiceWhenNoPhoneWaitsForACarrier(t *testing.T) {
	for _, c := range []struct {
		name    string
		answer  string
		targets []Target
		runs    bool
	}{
		{"paired and waiting for its carrier (control)", "SUCCESS: Validated pairing", []Target{{Phone: phone}}, true},
		{"paired and now carrying traffic", "SUCCESS: Validated pairing", []Target{{Phone: phone, Carrier: true}}, false},
		{"not paired", "ERROR: Could not validate with device", []Target{{Phone: phone}}, false},
		{"unplugged", "SUCCESS: Validated pairing", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeHost{installed: true, running: true, answers: map[string][]string{"validate": {c.answer}}}
			m, _ := mgr(f)
			m.Step(context.Background(), c.targets)
			if m.Running() != c.runs {
				t.Errorf("running = %v, want %v (calls %v)", m.Running(), c.runs, f.log)
			}
		})
	}
}

// The same phone in the same port after a replug has a new device number and is asked again;
// the answers of phones that are gone are dropped; the tool's line is cut and made printable.
func TestAReplugIsAskedAgainAndAnswersArePruned(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"validate": {"ERROR: Could not validate with device"}}}
	m, _ := mgr(f)
	m.Check(context.Background(), phone)
	if m.NeedsCheck(phone) {
		t.Fatal("control: a phone that is not paired is not asked again at once")
	}
	again := phone
	again.Dev = 9
	if !m.NeedsCheck(again) {
		t.Error("the same phone, plugged in again, is not asked")
	}
	m.Step(context.Background(), []Target{{Phone: again}})
	if _, ok := m.Last(phone); ok {
		t.Error("the answer of the earlier plug is kept")
	}
	r := Classify("validate", "weird \x1b[31m"+strings.Repeat("x", 500)+"\nsecond", errors.New("x"))
	if len(r.Message) > 300 || strings.ContainsRune(r.Message, 0x1b) {
		t.Errorf("an uncleaned tool line: %q", r.Message)
	}
	if got := (Phone{Serial: "00008030001234567890ABCD"}).UDID(); got != "00008030-001234567890ABCD" {
		t.Errorf("udid %q", got)
	}
}

// A phone whose owner chose Don't Trust is not asked again by itself (the pair action is how it
// is tried again), as one that is not paired is not. The control: a locked phone is asked again after a while.
func TestADeniedPhoneIsNotAskedAgain(t *testing.T) {
	f := &fakeHost{installed: true, answers: map[string][]string{"pair": {"ERROR: Device 1 said that the user denied the trust dialog."}}}
	m, now := mgr(f)
	if r := m.Pair(context.Background(), phone); r.State != Denied {
		t.Fatalf("%v", r)
	}
	*now = now.Add(time.Hour)
	if m.NeedsCheck(phone) {
		t.Error("a phone whose owner chose Don't Trust is asked again by itself")
	}
	g := &fakeHost{installed: true, answers: map[string][]string{"validate": {"ERROR: because a passcode is set"}}}
	m2, now2 := mgr(g)
	m2.Check(context.Background(), phone)
	*now2 = now2.Add(time.Hour)
	if !m2.NeedsCheck(phone) {
		t.Error("control: an hour after a locked answer the phone is not asked again")
	}
}

// The rows below are the real tool's refusals as the source gives them (idevicepair.c, LOCKDOWN_E_PASSWORD_PROTECTED,
// _PAIRING_DIALOG_RESPONSE_PENDING, _USER_DENIED_PAIRING and the lockdown connection failure); the first real-phone
// run (2026-11-27) showed the box's own messages for them, which the next test holds, and gave no raw tool text.
func TestClassifyFromSourceRows(t *testing.T) {
	for _, c := range []struct {
		verb, out string
		want      State
	}{
		{"pair", "ERROR: Could not validate with device 0000 because a passcode is set. Please enter the passcode on the device and retry.\n", Locked},
		{"pair", "ERROR: Please accept the trust dialog on the screen of device 0000, then attempt to pair again.\n", TrustWait},
		{"pair", "ERROR: Device 0000 said that the user denied the trust dialog.\n", Denied},
		{"pair", "ERROR: Could not connect to lockdownd, error code -8\n", NoDevice}, // the multiplexer: a dropped USB connection
		{"validate", "ERROR: Could not connect to lockdownd, error code -7\n", NoDevice},
		{"pair", "No device found with udid 0000, is it plugged in?\n", NoDevice},
	} {
		if got := Classify(c.verb, c.out, errExit); got.State != c.want {
			t.Errorf("%q: %s, want %s", c.out, got.State, c.want)
		}
	}
	// What the box said on the real phone, by state.
	if r := Classify("pair", "ERROR: Please accept the trust dialog on the screen of device 0000, then attempt to pair again.\n", errExit); r.Message != "the phone is asking whether to trust this box: tap Trust on the phone" {
		t.Errorf("trust-waiting says %q", r.Message)
	}
	if r := Classify("pair", "SUCCESS: Paired with device 0000\n", nil); r.Message != "paired with the phone" {
		t.Errorf("paired says %q", r.Message)
	}
}

// locHost is a host that also says where the phone is: each call to Find gives the next place, the last
// one repeating. A place with ok false is a phone that is not on the bus.
type place struct {
	bus, dev int
	ok       bool
}

type locHost struct {
	*fakeHost
	seq []place
	i   int
	now *time.Time
}

func (h *locHost) Find(string) (int, int, bool) {
	if h.now != nil {
		*h.now = h.now.Add(time.Second)
	}
	p := h.seq[min(h.i, len(h.seq)-1)]
	h.i++
	return p.bus, p.dev, p.ok
}

// The fault of the first real-phone run: Trust was tapped, the phone reset its USB connection, and the tool's
// answer at that moment said the user denied the dialog. The phone is waited for and asked again, and is paired.
// The controls: the same answer from a phone that stayed on the bus is a denial, and a phone that never comes
// back is said to be gone, not denied.
func TestAPhoneThatResetsAfterTrustIsWaitedFor(t *testing.T) {
	denied := "ERROR: Device 1 said that the user denied the trust dialog."
	for _, refusal := range []string{denied, "ERROR: Could not connect to lockdownd, error code -8", "weird"} {
		f := &fakeHost{installed: true, answers: map[string][]string{"pair": {refusal}, "validate": {"SUCCESS: Validated pairing"}}}
		m, _ := mgr(f)
		// at the answer the phone is gone, then back with a new device number
		m.Host = &locHost{fakeHost: f, seq: []place{{1, 4, false}, {1, 4, false}, {1, 9, true}}}
		r := m.Pair(context.Background(), phone)
		if r.State != Paired {
			t.Errorf("%q: %v", refusal, r)
		}
		if got := strings.Join(f.log, " "); !strings.Contains(got, "pair stop prepare start validate") {
			t.Errorf("%q: the phone was not asked again after it came back: %s", refusal, got)
		}
		// what the status reads is the phone's new number
		if _, ok := m.Last(Phone{Port: "1-2", Serial: "S1", Bus: 1, Dev: 9}); !ok {
			t.Errorf("%q: the new plug's result is not kept", refusal)
		}
	}
	// control: it stayed on the bus under the same number, so its owner did choose Don't Trust
	f := &fakeHost{installed: true, answers: map[string][]string{"pair": {denied}}}
	m, _ := mgr(f)
	m.Host = &locHost{fakeHost: f, seq: []place{{1, 4, true}}}
	if r := m.Pair(context.Background(), phone); r.State != Denied || f.calls["pair"] != 1 {
		t.Errorf("a phone that stayed: %v pair=%d", r, f.calls["pair"])
	}
	// it never comes back
	g := &fakeHost{installed: true, answers: map[string][]string{"pair": {denied}}}
	m2, now := mgr(g)
	m2.Host = &locHost{fakeHost: g, seq: []place{{1, 4, false}}, now: now}
	if r := m2.Pair(context.Background(), phone); r.State != NoDevice || strings.Contains(r.Message, "denied") || strings.Contains(r.Message, "Don't Trust") {
		t.Errorf("a phone that never came back: %v", r)
	}
	// it came back and still does not trust the box: the pair is asked again, and the owner's tap then counts
	h := &fakeHost{installed: true, answers: map[string][]string{
		"pair":     {denied, "SUCCESS: Paired with device 1"},
		"validate": {"ERROR: Could not validate with device 1", "SUCCESS: Validated pairing"}}}
	m3, _ := mgr(h)
	m3.Host = &locHost{fakeHost: h, seq: []place{{1, 4, false}, {1, 9, true}}}
	if r := m3.Pair(context.Background(), phone); r.State != Paired || h.calls["pair"] != 2 {
		t.Errorf("a second tap after the reset: %v pair=%d", r, h.calls["pair"])
	}
}

// recHost is a host that also knows which pairing records the box holds.
type recHost struct {
	*fakeHost
	has bool
}

func (h *recHost) HasRecord(string) bool { return h.has }

// The real-phone rerun: the owner tapped Don't Trust after the box's record was moved aside, the action
// answered so, and the status still said paired, as the phone answered a check without a record on the box.
// A paired answer is not kept while the box holds no record, and the pair action's result is the only
// answer left for the phone. Control: with a record, and with a pair that succeeds, it still says paired.
func TestPairedIsNotKeptWithoutARecord(t *testing.T) {
	ctx := context.Background()
	f := &fakeHost{installed: true, answers: map[string][]string{"validate": {"SUCCESS: Validated pairing"}}}
	m, _ := mgr(f)
	m.Host = &recHost{fakeHost: f, has: false}
	if r := m.Check(ctx, phone); r.State != NotPaired {
		t.Errorf("no record: %v", r)
	}
	m.Host = &recHost{fakeHost: f, has: true}
	if r := m.Check(ctx, phone); r.State != Paired {
		t.Errorf("control, a record: %v", r)
	}
	// a pair that is denied replaces a kept paired answer under the old device number too
	g := &fakeHost{installed: true, answers: map[string][]string{"pair": {"ERROR: Device 1 said that the user denied the trust dialog."}}}
	m2, _ := mgr(g)
	m2.Host = &recHost{fakeHost: g, has: true}
	old := Phone{Port: "1-2", Serial: "S1", Bus: 1, Dev: 3}
	m2.set(old, Result{State: Paired, Message: "paired with the phone"})
	if r := m2.Pair(ctx, phone); r.State != Denied {
		t.Fatalf("denied: %v", r)
	}
	if r, ok := m2.Last(old); ok {
		t.Errorf("a kept answer from before survives: %v", r)
	}
	// control: a pair that succeeds says paired
	h := &fakeHost{installed: true, answers: map[string][]string{"pair": {"SUCCESS: Paired with device 1"}, "validate": {"SUCCESS: Validated pairing"}}}
	m3, _ := mgr(h)
	m3.Host = &recHost{fakeHost: h, has: true}
	if r := m3.Pair(ctx, phone); r.State != Paired {
		t.Errorf("control pair: %v", r)
	}
}
