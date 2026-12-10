package ppp

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/termsafe"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
)

// SecretReader reads a secret by its reference.
type SecretReader interface {
	Get(ref string) ([]byte, error)
}

// Options say where things are.
type Options struct {
	Root    string // the state dataset: the session history is kept here
	RunDir  string // logs, round trip files and the hook links
	Pppd    string
	Secrets SecretReader
	Log     *slog.Logger
	// Dialers set up what pppd runs over, by kind, for kinds other than PPPoE.
	Dialers map[string]Dialer
	// OS is the system. Tests replace it.
	OS OS
}

// Subsystem runs every PPP client.
type Subsystem struct {
	o     Options
	rt    *wan.Runtime
	os    OS
	dir   *store.Dir
	topic string

	mu      sync.Mutex
	rec     Record
	clients map[string]*client
	// dnsRefused is, for each client, the servers its peer offered that the checks left out.
	dnsRefused map[string][]string
	// peerOverlap is, for each client, what is wrong with a peer address that lies inside a prefix the box has.
	peerOverlap map[string]string
	ctx        context.Context

	sleep func(ctx context.Context, d time.Duration) bool // tests replace it
}

const recordFile = "ppp.json"

// New returns the subsystem, and takes pppd's hooks.
func New(rt *wan.Runtime, o Options) (*Subsystem, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	dir, err := store.OpenDir(filepath.Join(o.Root, "ppp"))
	if err != nil {
		return nil, err
	}
	s := &Subsystem{o: o, rt: rt, dir: dir, topic: "ppp-client", clients: map[string]*client{}, ctx: context.Background()}
	if _, err := dir.Load(recordFile, &s.rec); err != nil {
		return nil, err
	}
	s.os = o.OS
	if s.os == nil {
		s.os = newOS(o.Log)
	}
	if err := s.hookLinks(); err != nil {
		return nil, err
	}
	rt.Hooks.Handle("pppd", s.hookEvent)
	rt.Add(s)
	return s, nil
}

// hookLinks makes one link to the hook per event, in a directory only root can write, as pppd
// runs whatever is there as root.
func (s *Subsystem) hookLinks() error {
	d := filepath.Join(s.o.RunDir, "hooks")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	os.Chmod(s.o.RunDir, 0o700)
	os.Chmod(d, 0o755)
	for _, n := range HookNames {
		p := filepath.Join(d, n)
		if t, err := os.Readlink(p); err == nil && t == s.rt.HookPath {
			continue
		}
		os.Remove(p)
		if err := os.Symlink(s.rt.HookPath, p); err != nil {
			return err
		}
	}
	return nil
}

func (s *Subsystem) now() time.Time { return s.rt.Now() }

func (s *Subsystem) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.dir.Save(recordFile, s.rec); err != nil {
		s.o.Log.Error("saving the PPP session history", "error", err)
	}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "ppp" }

// DependsOn implements recon.Subsystem: the parent has to be there, with its MTU.
func (s *Subsystem) DependsOn() []string { return []string{"links"} }

// Desired is the clients the config wants.
type Desired struct{ Specs map[string]Spec }

// Desired implements recon.Subsystem. Pure.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	d := Desired{Specs: map[string]Spec{}}
	for _, path := range []string{pschema.PPPoEPath, pschema.L2TPPath} {
		if e.Registry.Object(path) == nil {
			continue
		}
		for _, r := range e.Rows(path) {
			if !r.Enabled() {
				continue
			}
			d.Specs[r.ID] = SpecOf(path, r)
		}
	}
	return d, nil
}

// Actual is what's being supervised.
type Actual struct{ Specs map[string]Spec }

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := Actual{Specs: map[string]Spec{}}
	for id, c := range s.clients {
		a.Specs[id] = c.spec
	}
	return a, nil
}

type opData struct {
	Do   string // start, restart, stop, update, replace
	Spec Spec
	ID   string
	// From and Old are, for a replace, the removed row's id and the client it ran.
	From string
	Old  Spec
}

// replacedClients pairs each wanted client that has no client of its own with the client of a row the config
// no longer has that runs the same interface: by the new row's id, the old row's. Each old client goes to at
// most one new row, the first in id order, so the result does not depend on map order.
func replacedClients(d Desired, a Actual) map[string]string {
	out := map[string]string{}
	var gone []string
	for id := range a.Specs {
		if _, ok := d.Specs[id]; !ok {
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return out
	}
	sort.Strings(gone)
	var fresh []string
	for id := range d.Specs {
		if _, ok := a.Specs[id]; !ok {
			fresh = append(fresh, id)
		}
	}
	sort.Strings(fresh)
	for _, old := range gone {
		for _, id := range fresh {
			if out[id] == "" && d.Specs[id].Name == a.Specs[old].Name {
				out[id] = old
				break
			}
		}
	}
	return out
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(Desired)
	var a Actual
	if actual != nil {
		a = actual.(Actual)
	}
	var ops []recon.Op
	ids := make([]string, 0, len(d.Specs))
	for id := range d.Specs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	replaces := replacedClients(d, a)
	for _, id := range ids {
		w := d.Specs[id]
		got, ok := a.Specs[id]
		switch {
		case !ok && replaces[id] != "":
			// A new row for a client whose row this commit removes (A-5749): a new object, so the old pppd is
			// stopped first and the new one dials with the new row's settings and a record of its own. Started
			// beside the old one, it would fight it for the interface's name and the session.
			old := replaces[id]
			ops = append(ops, recon.Op{Kind: "restart", Object: w.Kind + " client " + w.Name, Detail: "a new row: the old session ends and the client dials again with the new row's settings",
				Impact: schema.Restart, Data: opData{Do: "replace", Spec: w, ID: id, From: old, Old: a.Specs[old]}})
		case !ok:
			ops = append(ops, recon.Op{Kind: "start", Object: w.Kind + " client " + w.Name, Impact: schema.Live, Data: opData{Do: "start", Spec: w, ID: id}})
		case got.Restart != w.Restart:
			ops = append(ops, recon.Op{Kind: "restart", Object: w.Kind + " client " + w.Name, Detail: "the session ends and dials again", Impact: schema.Restart, Data: opData{Do: "restart", Spec: w, ID: id}})
		case fmt.Sprint(got.Live) != fmt.Sprint(w.Live):
			ops = append(ops, recon.Op{Kind: "update", Object: w.Kind + " client " + w.Name, Detail: "retry and IPv6 settings, the session stays", Impact: schema.Live, Data: opData{Do: "update", Spec: w, ID: id}})
		}
	}
	gone := []string{}
	stopped := map[string]bool{}
	for _, old := range replaces {
		stopped[old] = true
	}
	for id := range a.Specs {
		if _, ok := d.Specs[id]; !ok && !stopped[id] {
			gone = append(gone, id)
		}
	}
	sort.Strings(gone)
	for _, id := range gone {
		g := a.Specs[id]
		ops = append(ops, recon.Op{Kind: "stop", Object: g.Kind + " client " + g.Name, Detail: "the session ends", Impact: schema.Restart, Remove: true, Data: opData{Do: "stop", Spec: g, ID: id}})
	}
	return ops
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(opData)
		switch d.Do {
		case "start":
			s.start(d.Spec)
		case "restart":
			s.stop(d.ID, "configuration changed")
			s.start(d.Spec)
		case "replace":
			s.stop(d.From, "configuration changed")
			if d.Old.Parent != "" && d.Old.VLANPriority >= 0 {
				s.os.VLANPriority(d.Old.Parent, -1)
			}
			s.start(d.Spec)
		case "stop":
			s.stop(d.ID, "operator")
			if d.Spec.Parent != "" && d.Spec.VLANPriority >= 0 {
				s.os.VLANPriority(d.Spec.Parent, -1)
			}
		case "update":
			s.mu.Lock()
			if c := s.clients[d.ID]; c != nil {
				c.spec.Live = d.Spec.Live
				if c.att != nil && c.att.Iface != "" {
					go s.setSysctls(c.spec.Name, d.Spec.Live)
				}
			}
			s.mu.Unlock()
		}
	}
	s.save()
	return nil
}

// start begins supervising a client. A pppd still running for it from before a restart of the
// core, started with the same settings, is taken over rather than started again.
func (s *Subsystem) start(sp Spec) {
	s.mu.Lock()
	ctx, cancel := context.WithCancel(s.ctx)
	c := &client{spec: sp, cancel: cancel, done: make(chan struct{}), wake: make(chan struct{}, 1)}
	rec := s.rec.client(sp.ID, sp.Name)
	rec.Path = sp.Path
	adopt := rec.Pid != 0 && rec.Restart == sp.Restart && s.os.Alive(rec.Pid, sp.Name, sp.ID)
	stale := 0
	if adopt {
		c.pid = rec.Pid
		c.att, c.logOff = s.takenAttempt(sp, rec)
		s.o.Log.Info("taking over a running pppd", "topic", s.topic, "client", sp.Name, "pid", rec.Pid)
	} else {
		if rec.Pid != 0 && s.os.Alive(rec.Pid, sp.Name, sp.ID) {
			s.os.Signal(rec.Pid, "term")
			stale = rec.Pid
		}
		rec.Pid = 0
		if rec.Current != nil {
			rec.endSession(s.now(), "core-stopped", "")
		}
	}
	s.clients[sp.ID] = c
	s.mu.Unlock()
	go func() {
		// The old pppd still owns the interface name and the session, so the new one waits
		// for it to go: never two live pppd for one link.
		if stale != 0 && !s.reapStale(ctx, stale, sp) {
			close(c.done)
			return
		}
		s.runClient(ctx, c)
	}()
}

// Timings of reapStale: how long a pppd told to stop has before it is killed, how often it is
// looked at, and how long after the stop a pppd that survives the kill is reported.
const (
	staleTermGrace = 10 * time.Second
	stalePoll      = 100 * time.Millisecond
	staleKillPoll  = 5 * time.Second
)

func (s *Subsystem) pause(ctx context.Context, d time.Duration) bool {
	if s.sleep != nil {
		return s.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// reapStale waits for a pppd of changed settings, already told to stop, to exit. After
// staleTermGrace it is killed. It returns false only if ctx ended first; a pppd that outlives
// the kill is waited for and reported, as dialling beside it would fight over the interface.
func (s *Subsystem) reapStale(ctx context.Context, pid int, sp Spec) bool {
	var waited time.Duration
	killed, reported := false, false
	for s.os.Alive(pid, sp.Name, sp.ID) {
		if !killed && waited >= staleTermGrace {
			s.logger().Warn("the old pppd ignored the stop, killing it", "client", sp.Name, "pid", pid)
			s.os.Signal(pid, "kill")
			killed = true
		}
		if killed && !reported && waited >= staleTermGrace+staleKillPoll {
			s.logger().Error("the old pppd is still there after a kill; not dialling beside it", "client", sp.Name, "pid", pid)
			reported = true
		}
		if !s.pause(ctx, stalePoll) {
			return false
		}
		waited += stalePoll
	}
	return true
}

// stop ends a client's session and its supervision.
func (s *Subsystem) stop(id, why string) {
	s.mu.Lock()
	c := s.clients[id]
	if c == nil {
		s.mu.Unlock()
		return
	}
	if c.stopWhy == "" {
		c.stopWhy = why
	}
	delete(s.clients, id)
	s.mu.Unlock()
	c.cancel()
	select {
	case <-c.done:
	case <-time.After(15 * time.Second):
		s.o.Log.Warn("pppd didn't stop in 15 s", "topic", s.topic, "client", c.spec.Name)
	}
}

// Run keeps the clients' context for as long as the core runs. Stopping the core leaves pppd
// running, to be taken over by the next one (A-228).
func (s *Subsystem) Run(ctx context.Context) {
	<-ctx.Done()
}

// Verify implements recon.Subsystem: each client is supervised.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d, _ := desired.(Desired)
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []recon.Drift
	for id, sp := range d.Specs {
		if _, ok := s.clients[id]; !ok {
			out = append(out, recon.Drift{Object: sp.Kind + " client " + sp.Name, Field: "supervised", Want: "yes", Got: "no"})
		}
	}
	return out
}

// Owns says whether an interface is a PPP client's, so the address and link subsystems don't
// list it, or pppd's address on it, as something nobody here made.
func (s *Subsystem) Owns(iface string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.clients {
		if c.spec.Name == iface {
			return true
		}
	}
	return false
}

// UnderlayServers is the server address each L2TP client's current attempt uses, by the client's
// row id: what a strict underlay's host route and rule go to (A-751). The dialer kicks a reconcile
// as it notes one, so they're in before it dials.
func (s *Subsystem) UnderlayServers() map[string]netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]netip.Addr{}
	for id, c := range s.clients {
		if a, err := netip.ParseAddr(c.notes["resolved-connect-to"]); err == nil {
			out[id] = a.Unmap()
		}
	}
	return out
}

// PeerLinkLocals is each session's far end link-local address while its IPv6CP is open, by
// interface name: what a BGP peer written peer%<interface> connects to. Each change comes with a
// hook, which kicks a reconcile, so BIRD's config follows a session up, down and to a new address.
func (s *Subsystem) PeerLinkLocals() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for id, c := range s.clients {
		rec := s.rec.Clients[id]
		if rec == nil || rec.Current == nil || c.att == nil || c.att.IPv6CP != "opened" {
			continue
		}
		// The hook socket is a trust boundary: only an IPv6 link-local address goes on to BIRD's
		// config, whatever else the environment holds.
		if a, err := netip.ParseAddr(strings.Split(rec.Env["LLREMOTE"], "%")[0]); err == nil && a.Is6() && a.IsLinkLocalUnicast() {
			out[c.spec.Name] = a.String()
		}
	}
	return out
}

// hookValue is a value from pppd's hook made safe to keep and show: the access concentrator's and the
// peer's names are chosen by whoever answers on the wire, and reach the status, the log and a
// terminal. A control character becomes a visible escape.
func hookValue(v string) string {
	return strings.NewReplacer("\n", "\\n", "\t", "\\t").Replace(termsafe.Clean(v))
}

// hookEvent takes one run of the hook from pppd.
func (s *Subsystem) hookEvent(m hook.Message) {
	event := ""
	if len(m.Args) > 0 {
		event = filepath.Base(m.Args[0])
	}
	s.mu.Lock()
	c := s.clients[m.Owner]
	if c == nil {
		s.mu.Unlock()
		s.o.Log.Warn("a pppd hook for no client", "topic", s.topic, "owner", m.Owner, "event", event)
		return
	}
	now := s.now()
	rec := s.rec.client(c.spec.ID, c.spec.Name)
	if rec.Env == nil {
		rec.Env = map[string]string{}
	}
	for k, v := range m.Env {
		switch k {
		case "IFNAME", "IPLOCAL", "IPREMOTE", "DNS1", "DNS2", "LLLOCAL", "LLREMOTE", "PEERNAME", "ACNAME", "MACREMOTE", "CONNECT_TIME", "BYTES_SENT", "BYTES_RCVD", "SPEED":
			rec.Env[k] = hookValue(v)
		}
	}
	c.hooked = true
	up := false
	switch event {
	case "ip-up":
		if c.att != nil {
			c.att.IPCP = "opened"
		}
		up = true
	case "ipv6-up":
		if c.att != nil {
			c.att.IPv6CP = "opened"
		}
		up = true
	case "ip-down":
		if c.att != nil {
			c.att.IPCP = "stopped"
		}
	case "ipv6-down":
		if c.att != nil {
			c.att.IPv6CP = "stopped"
		}
	}
	first := false
	if up && rec.Current == nil {
		first = true
		ses := &Session{Client: c.spec.Name, Started: now, AttemptsBefore: rec.AttemptsBefore, FirstFailure: rec.FirstFailure}
		if !rec.DownSince.IsZero() {
			ses.DownBefore = Dur(now.Sub(rec.DownSince))
			rec.LastDownFor = ses.DownBefore
		}
		rec.Current = ses
		rec.AttemptsBefore, rec.FirstFailure = 0, ""
		c.boot++
		c.attempt = 0
	}
	if cur := rec.Current; cur != nil && up {
		fillSession(cur, rec.Env, c.att, c.notes)
		cur.MTU = s.os.Link(c.spec.Name).MTU
	}
	name := c.spec.Name
	s.mu.Unlock()
	s.save()
	switch {
	case first:
		s.o.Log.Info("session up", "topic", s.topic, "client", name, "event", event, "detail", describeEnv(m.Env, "IPLOCAL", "IPREMOTE", "LLLOCAL", "LLREMOTE", "ACNAME", "MACREMOTE"))
		s.rt.Publish("ppp.session.up", name)
	case up:
		s.o.Log.Info("protocol up", "topic", s.topic, "client", name, "event", event, "detail", describeEnv(m.Env, "IPLOCAL", "IPREMOTE", "LLLOCAL", "LLREMOTE"))
	default:
		s.o.Log.Info("protocol down", "topic", s.topic, "client", name, "event", event)
	}
	s.rt.Kick(name + " " + event)
}

func fillSession(cur *Session, env map[string]string, a *Attempt, notes map[string]string) {
	cur.LocalAddress, cur.RemoteAddress = env["IPLOCAL"], env["IPREMOTE"]
	if ll := env["LLLOCAL"]; ll != "" {
		cur.LocalIfID = interfaceID(ll)
	}
	cur.ACName, cur.ACMAC = env["ACNAME"], strings.ToLower(env["MACREMOTE"])
	if a != nil {
		cur.AuthMethod = a.Auth
		cur.SessionID = a.SessionID
		cur.ServiceName = a.ServiceName
		if cur.ServiceName == "" {
			cur.ServiceName = a.OfferedSvc
		}
		if cur.ACName == "" {
			cur.ACName = a.ACName
		}
		cur.MRU = a.OurMRU
		if cur.MRU == 0 {
			cur.MRU = 1500
		}
	}
	if notes != nil {
		cur.PeerHostName, cur.PeerAddress = notes["peer-host-name"], notes["peer-address"]
		fmt.Sscan(notes["peer-port"], &cur.PeerPort)
	}
}

// canonIP writes an address as RFC 5952 does, as everywhere else (D-76): pppd hands link-local
// addresses over with every group in full, such as fe80::0001:0002:0000:0004. Anything that
// isn't an address is left as it is.
func canonIP(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

// interfaceID is the low 64 bits of a link-local address, as ::x:x:x:x.
func interfaceID(ll string) string {
	a, err := netip.ParseAddr(strings.Split(ll, "%")[0])
	if err != nil || !a.Is6() {
		return ""
	}
	b := a.As16()
	var id [16]byte
	copy(id[8:], b[8:])
	return netip.AddrFrom16(id).String()
}

// Wake has a client try again now, ending a failed state.
func (s *Subsystem) wakeClient(c *client) {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// errNoClient is an action on a row that isn't running.
var errNoClient = recon.Refused("E-PPP-12", "this client isn't running: it's disabled, or its commit hasn't applied")

// Alerts implements recon.Alerter: a session whose log says a protocol opened, with no hook from
// pppd for 10 s after, as when a hook link is gone, which pppd 2.5.3 skips without a word (measured,
// TestPPPoEMissingHookRaisesAnAlarm). Nothing failed, and the session's routes and history would be missing without a word.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []recon.Alert
	now := s.now()
	for _, c := range s.clients {
		if c.pid == 0 || c.hooked || c.att == nil || c.lcpUp.IsZero() || now.Sub(c.lcpUp) < 10*time.Second {
			continue
		}
		if c.att.IPCP == "opened" || c.att.IPv6CP == "opened" {
			out = append(out, recon.Alert{Kind: "ppp-hook-missing:" + c.spec.Name, Detail: c.spec.Name + "'s session is up by pppd's log, and no hook has come from it: its routes and history are missing"})
		}
	}
	for id, why := range s.peerOverlap {
		if c := s.clients[id]; c != nil {
			out = append(out, recon.Alert{Kind: "wan-overlap:" + c.spec.Name, Severity: "warning", Detail: why + ". The session is kept"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// takenAttempt is what a core that takes over a running pppd starts from: the attempt the last
// core kept, and the offset in the log it had read to. A record from before the attempt was kept
// has neither, so the log is read from the top, and what the hooks said of the session stands for
// the protocols they brought up, as the top of the log may be gone. Called with s.mu held.
func (s *Subsystem) takenAttempt(sp Spec, rec *ClientRec) (*Attempt, int64) {
	if rec.Att != nil {
		return rec.Att.Restore(), rec.LogOffset
	}
	a := NewAttempt(sp.Kind)
	if rec.Current != nil {
		a.LCP = "opened"
		if rec.Env["IPLOCAL"] != "" {
			a.IPCP = "opened"
		}
		if rec.Env["LLREMOTE"] != "" {
			a.IPv6CP = "opened"
		}
		s.o.Log.Warn("taking over a pppd with no saved negotiation: what the hooks reported stands in for it", "topic", s.topic, "client", sp.Name)
	}
	return a, 0
}
