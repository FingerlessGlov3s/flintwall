// Package iphone is the pairing an iPhone's USB tether needs before it carries traffic (A-3302 to
// A-3310). The phone's network function stays without a carrier until the host has a pairing record the
// phone trusts, made once with the phone unlocked and a tap on Trust, and checked again at every
// connect. The image carries usbmuxd and idevicepair for it; this package starts usbmuxd only while a
// phone that a tether row has needs it, runs them as the unprivileged usbmux account, and keeps the
// record on the state dataset.
package iphone

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
)

// AppleVendor is Apple's USB vendor id, as sysfs spells it.
const AppleVendor = "05ac"

// Where things are. The state directory is on the state dataset, so a pairing record outlives a reboot
// and an update; /var/lib/lockdown in the image is a link to it, for what looks there.
const (
	StateDir = "/var/lib/flintwall/lockdown"
	// RecordsDir is the daemon's own configuration directory, which /var/lib/lockdown links to. The daemon
	// sets that directory's mode to 0775 each time it starts (measured on the image's own daemon), so it
	// is one level down in StateDir, whose mode it is not told of and whose owner alone passes.
	RecordsDir = StateDir + "/records"
	RunDir     = "/run/flintwall/usbmuxd"
	Account    = "usbmux"
	Usbmuxd    = "/usr/sbin/usbmuxd"
	Idevpair   = "/usr/bin/idevicepair"
	socketRel  = "sock"
	pidRel     = "pid"
)

// State is what is known of a phone's pairing.
type State string

const (
	Unknown     State = "unknown"       // not checked yet
	Paired      State = "paired"        // the phone accepted the saved record
	NotPaired   State = "not-paired"    // there is no record the phone trusts
	Locked      State = "locked"        // the phone is locked, so it can't answer
	TrustWait   State = "trust-waiting" // the phone is asking its owner to tap Trust
	Denied      State = "denied"        // its owner tapped Don't Trust
	NoDevice    State = "no-device"     // usbmuxd does not see the phone
	Failed      State = "error"         // something else went wrong
	Unavailable State = "unavailable"   // the image has no pairing tools
)

// Result is one check or pairing: the state, and a sentence for the operator.
type Result struct {
	State   State
	Message string
	At      time.Time
}

// Classify reads what idevicepair printed and whether it succeeded. The messages are libimobiledevice's
// own (idevicepair.c); a line it does not know is shown as it is and counts as an error, so a message
// that changes is seen rather than taken for a state.
func Classify(verb, out string, err error) Result {
	first := firstLine(out)
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "success") && err == nil:
		if verb == "pair" {
			return Result{State: Paired, Message: "paired with the phone"}
		}
		return Result{State: Paired, Message: "the phone accepted the saved pairing"}
	case strings.Contains(low, "passcode") || strings.Contains(low, "device is locked"):
		return Result{State: Locked, Message: "the phone is locked: unlock it, keep it unlocked, and try again"}
	case strings.Contains(low, "trust dialog") && strings.Contains(low, "denied"):
		return Result{State: Denied, Message: "the phone's owner chose Don't Trust: unplug it, plug it in, and pair again, tapping Trust"}
	case strings.Contains(low, "accept the trust dialog") || strings.Contains(low, "trust this computer") || strings.Contains(low, "pairing dialog"):
		return Result{State: TrustWait, Message: "the phone is asking whether to trust this box: tap Trust on the phone"}
	case strings.Contains(low, "no device found"):
		return Result{State: NoDevice, Message: "no iPhone is visible to the pairing service: check the cable, and that the phone is awake and unlocked"}
	case strings.Contains(low, "could not connect to lockdownd"):
		// libimobiledevice's lockdown connection failed: error -8 is the multiplexer, -7 a timeout, -3
		// a reply that was cut short. All are what a phone that dropped its USB connection gives.
		return Result{State: NoDevice, Message: "the phone dropped its connection to the pairing service: " + clean(first)}
	case verb == "validate" && err != nil && (strings.Contains(low, "validate") || strings.Contains(low, "not paired") || strings.Contains(low, "invalid") || strings.Contains(low, "pairing")):
		return Result{State: NotPaired, Message: "the phone has not been paired with this box, or no longer trusts it: unlock it and run the pair action, then tap Trust"}
	case err != nil:
		if first == "" {
			first = err.Error()
		}
		return Result{State: Failed, Message: "the pairing tool said: " + clean(first)}
	}
	return Result{State: Failed, Message: "the pairing tool gave an answer that is not understood: " + clean(first)}
}

// clean is a line of the tool's own text made fit to show: printable characters only, and cut. The line
// can hold the phone's own strings, which reach the status, an alarm and what sends alarms on.
func clean(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if !unicode.IsPrint(r) {
			r = ' '
		}
		if n++; n > 200 {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

// Host is what the manager needs of the box, so a test can stand in for it.
type Host interface {
	// Prepare makes the state and run directories, owned by the unprivileged account, and gives the account
	// the USB device node of the phone at this bus and device number.
	Prepare(bus, dev int) error
	// StartMux starts usbmuxd as the unprivileged account, listening on the socket.
	StartMux(ctx context.Context) error
	// StopMux stops the usbmuxd StartMux started, if one is running.
	StopMux(ctx context.Context) error
	// MuxRunning says whether it is.
	MuxRunning() bool
	// Pair runs idevicepair with the verb (validate or pair), as the unprivileged account, with its
	// environment pointing at the state directory and the socket. It returns what the tool printed.
	// udid names the phone, so a second one on the bus is not the one answering ("" asks the first).
	Pair(ctx context.Context, verb, udid string) (string, error)
	// Installed says whether the image has the tools.
	Installed() bool
}

// Manager keeps usbmuxd running only while a phone needs it, and what it last learned of each phone.
type Manager struct {
	Host Host
	// Now is the clock; a test sets it.
	Now func() time.Time
	// Wait is how long a pairing waits for the Trust tap, and Poll how often it asks (a test shortens both).
	Wait, Poll time.Duration
	// Settle is how long after usbmuxd starts the phone is looked for.
	Settle time.Duration
	// Reenum is how long a refusal is held before it is believed: a phone resets its USB connection a moment
	// after Trust is tapped, and its tool's answer at that moment is the dialog going away, not an answer.
	Reenum time.Duration

	mu      sync.Mutex
	results map[string]Result // by the phone's USB port and serial
	busy    sync.Mutex
}

// New makes a manager over a host.
func New(h Host) *Manager {
	return &Manager{Host: h, Now: time.Now, Wait: 60 * time.Second, Poll: 2 * time.Second, Settle: 2 * time.Second, Reenum: 3 * time.Second, results: map[string]Result{}}
}

// Phone is a phone a tether row has: where it is and what the kernel calls it.
type Phone struct {
	Port, Serial string
	Bus, Dev     int
}

// key is the phone's place and identity, with the device number the kernel gave this plug: the same phone
// in the same port after a replug has a new number, so it is asked again.
func (p Phone) key() string { return fmt.Sprintf("%s/%s/%d", p.Port, p.Serial, p.Dev) }

// UDID is the id the pairing tool names a phone by: the USB serial, which for a phone with a 24-character
// one is written with a dash after the eighth.
func (p Phone) UDID() string {
	if len(p.Serial) == 24 {
		return p.Serial[:8] + "-" + p.Serial[8:]
	}
	return p.Serial
}

// Last is what is known of a phone.
func (m *Manager) Last(p Phone) (Result, bool) {
	if m == nil {
		return Result{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.results[p.key()]
	return r, ok
}

func (m *Manager) set(p Phone, r Result) Result {
	r.At = m.Now()
	m.mu.Lock()
	m.results[p.key()] = r
	m.mu.Unlock()
	return r
}

// Running says whether usbmuxd is running.
func (m *Manager) Running() bool { return m != nil && m.Host.MuxRunning() }

// retryAfter is how long a state that may change by itself waits before it is asked again.
const retryAfter = 30 * time.Second

// NeedsCheck says whether the phone should be checked now: it never has been since it was plugged in
// (a new port or serial is a new key), or the last answer was one that can change without anyone
// pairing, and has aged. A phone that is not paired stays so until the pair action is run, so a box
// does not ask a phone over and over.
func (m *Manager) NeedsCheck(p Phone) bool {
	if m == nil || !m.Host.Installed() {
		return false
	}
	r, ok := m.Last(p)
	if !ok {
		return true
	}
	switch r.State {
	case NotPaired, Denied:
		return false
	}
	return m.Now().Sub(r.At) >= retryAfter
}

// Check starts usbmuxd for the phone and asks whether the phone accepts the saved pairing.
func (m *Manager) Check(ctx context.Context, p Phone) Result {
	m.busy.Lock()
	defer m.busy.Unlock()
	if !m.Host.Installed() {
		return m.set(p, Result{State: Unavailable, Message: "this image has no pairing tools"})
	}
	if err := m.up(ctx, p); err != nil {
		return m.set(p, Result{State: Failed, Message: err.Error()})
	}
	r := m.ask(ctx, "validate", p.UDID())
	return m.set(p, r)
}

// ask runs the tool, asking again while the daemon has not yet seen the phone.
func (m *Manager) ask(ctx context.Context, verb, udid string) Result {
	var r Result
	for i := 0; i < 4; i++ {
		out, err := m.Host.Pair(ctx, verb, udid)
		r = Classify(verb, out, err)
		if r.State == Paired && udid != "" {
			// The box's own records decide: a phone that trusts some earlier host, or a tool that answered
			// as the dialog went away, is not a pairing this box holds.
			if rec, ok := m.Host.(Recorder); ok && !rec.HasRecord(udid) {
				r = Result{State: NotPaired, Message: "the box holds no pairing record for this phone: run the pair action and tap Trust when it asks"}
			}
		}
		if r.State != NoDevice || ctx.Err() != nil {
			return r
		}
		sleep(ctx, m.Settle)
	}
	return r
}

// Pair makes the pairing: the operator has unlocked the phone and will tap Trust. It asks until the
// phone says yes or no, up to Wait, then checks the new record.
func (m *Manager) Pair(ctx context.Context, p Phone) Result {
	m.busy.Lock()
	defer m.busy.Unlock()
	if !m.Host.Installed() {
		return m.set(p, Result{State: Unavailable, Message: "this image has no pairing tools"})
	}
	if err := m.up(ctx, p); err != nil {
		return m.set(p, Result{State: Failed, Message: err.Error()})
	}
	deadline := m.Now().Add(m.Wait)
	var r Result
	cur, validated := p, false
	for {
		r = m.ask(ctx, "pair", cur.UDID())
		if r.State == TrustWait || r.State == Locked {
			if !m.Now().Before(deadline) || ctx.Err() != nil {
				break
			}
			sleep(ctx, m.Poll)
			continue
		}
		if r.State == Paired || ctx.Err() != nil || !m.vanished(ctx, cur, r.State) {
			break
		}
		// A phone resets its USB connection right after Trust is tapped, and the tool's answer at that
		// moment is not the owner's. The same phone is waited for, and asked whether it trusts this box now.
		back, ok := m.comeBack(ctx, cur, deadline)
		if !ok {
			r = Result{State: NoDevice, Message: "the phone disconnected while pairing and did not come back in time: keep it plugged in and unlocked, run the pair action again and tap Trust when it asks"}
			break
		}
		cur = back
		if err := m.up(ctx, cur); err != nil {
			r = Result{State: Failed, Message: err.Error()}
			break
		}
		if v := m.ask(ctx, "validate", cur.UDID()); v.State == Paired {
			r, validated = Result{State: Paired, Message: "paired with the phone"}, true
			break
		}
		if !m.Now().Before(deadline) {
			r = Result{State: TrustWait, Message: r.Message}
			break
		}
	}
	if r.State == Paired && !validated {
		// What the phone needs at every connect is the check, so the pairing is not taken as done
		// until the check passes.
		if v := m.ask(ctx, "validate", cur.UDID()); v.State != Paired {
			r = Result{State: v.State, Message: "paired, but the check that follows failed: " + v.Message}
		}
	}
	if r.State == TrustWait {
		r.Message = "the phone is still asking whether to trust this box, and nobody tapped Trust in time: unlock the phone, run the pair action again and tap Trust when it asks"
	}
	m.forgetPhone(p)
	if cur != p {
		m.set(cur, r)
	}
	return m.set(p, r)
}

// forgetPhone drops what is kept of a phone under any device number, so the result of a pair action is
// the only answer left and a stale one from before a re-enumeration is not read after it.
func (m *Manager) forgetPhone(p Phone) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.results {
		if strings.HasPrefix(k, p.Port+"/"+p.Serial+"/") {
			delete(m.results, k)
		}
	}
}

// Locator is what a Host adds to say where a phone is by its USB serial now: its bus and device number,
// which change each time it re-enumerates. A host without it cannot tell a phone that went away from one
// that stayed, and every refusal is taken as given.
type Locator interface {
	Find(serial string) (bus, dev int, ok bool)
}

// Recorder is what a Host adds to say whether the box holds a pairing record for a phone, by its id.
type Recorder interface {
	HasRecord(udid string) bool
}

// vanished says whether the phone disconnected or re-enumerated during the pairing: it is gone, or has a
// new device number. A refusal from the tool is believed only if it did not.
func (m *Manager) vanished(ctx context.Context, p Phone, state State) bool {
	loc, ok := m.Host.(Locator)
	if !ok || p.Serial == "" {
		return false
	}
	if state == Denied {
		sleep(ctx, m.Reenum) // the reset follows the tap by a moment
	}
	bus, dev, here := loc.Find(p.Serial)
	return !here || bus != p.Bus || dev != p.Dev
}

// comeBack waits for the same phone, by its serial, to be on the bus again, until the deadline.
func (m *Manager) comeBack(ctx context.Context, p Phone, deadline time.Time) (Phone, bool) {
	loc := m.Host.(Locator)
	for {
		if bus, dev, ok := loc.Find(p.Serial); ok {
			np := p
			np.Bus, np.Dev = bus, dev
			return np, true
		}
		if !m.Now().Before(deadline) || ctx.Err() != nil {
			return p, false
		}
		sleep(ctx, m.Poll)
	}
}

// Target is a phone a tether row has, as the watcher is told of it.
type Target struct {
	Phone   Phone
	Carrier bool
}

// Step is one look at the phones: each that has no carrier and is due is asked, and the service is stopped
// when no phone is left waiting for a carrier, which is the only time it is needed. It runs outside the
// engine, from the watcher, so a slow tool or a pairing waiting for its tap holds nothing else up; what it
// learns is read by the pass and by the status.
func (m *Manager) Step(ctx context.Context, targets []Target) {
	if m == nil || !m.Host.Installed() {
		return
	}
	live := map[string]bool{}
	for _, t := range targets {
		live[t.Phone.key()] = true
	}
	m.prune(live)
	for _, t := range targets {
		if ctx.Err() != nil {
			return
		}
		if !t.Carrier && m.NeedsCheck(t.Phone) {
			m.Check(ctx, t.Phone)
		}
	}
	waiting := false
	for _, t := range targets {
		if r, ok := m.Last(t.Phone); !t.Carrier && ok && r.State == Paired {
			waiting = true
		}
	}
	if !waiting && m.Host.MuxRunning() {
		// A failed stop is tried again at the next look; it is never an apply's failure.
		m.Release(ctx)
	}
}

// Watch runs Step every interval until ctx ends, over what src says the phones are.
func (m *Manager) Watch(ctx context.Context, interval time.Duration, src func() []Target) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Step(ctx, src())
		}
	}
}

// prune forgets the answers of phones that are gone.
func (m *Manager) prune(live map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.results {
		if !live[k] {
			delete(m.results, k)
		}
	}
}

// Release stops usbmuxd, which a phone with a carrier does not need.
func (m *Manager) Release(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.busy.Lock()
	defer m.busy.Unlock()
	return m.Host.StopMux(ctx)
}

// up makes the daemon's start fresh for this phone: its device node given to the account, and the
// daemon started again so it opens the phone as it is now, not as an earlier plug left it.
func (m *Manager) up(ctx context.Context, p Phone) error {
	if p.Bus <= 0 || p.Dev <= 0 {
		return errors.New("the phone's USB bus and device number could not be read")
	}
	// The old daemon goes first: stopping it gives the device node back, and Prepare then gives the new one.
	if err := m.Host.StopMux(ctx); err != nil {
		return fmt.Errorf("stopping the old pairing service: %w", err)
	}
	if err := m.Host.Prepare(p.Bus, p.Dev); err != nil {
		return fmt.Errorf("preparing the pairing service: %w", err)
	}
	if err := m.Host.StartMux(ctx); err != nil {
		return fmt.Errorf("starting the pairing service: %w", err)
	}
	sleep(ctx, m.Settle)
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
