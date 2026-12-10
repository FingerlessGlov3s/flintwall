package dhcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/pool"
)

// Options say where things are.
type Options struct {
	Root   string // the state dataset: leases, histories and the DUID are kept here
	Paths  Paths
	Dhcpcd string // the program, or a wrapper with the same arguments
	DBDir  string // dhcpcd's own directory, for its DUID and lease files
	// OwnRunDir is where dhcpcd keeps its own pid files and sockets, /run/dhcpcd if empty.
	OwnRunDir string
	Log       *slog.Logger
	Proc      Proc
	OnExit    func(key string)
	// Unclaimed says a link is a USB tether device no tether row has: a phone that no row matches, which
	// the kernel may name eth9 and a client row for an absent eth9 would otherwise raise.
	// Nil takes every link as usable.
	Unclaimed func(name string) bool
	// Kernel reads the prefixes the kernel holds, for the check on a delegation. Nil: no such check.
	Kernel func() ([]KernelPrefix, error)
	// Secrets resolves a secret's reference, for an instance's file. Nil refuses any.
	Secrets interface {
		Get(ref string) ([]byte, error)
	}
}

// Proc is dhcpcd as processes, and what the subsystem reads of the system.
type Proc interface {
	Running(key string) (int, bool)
	Start(in Instance) error
	Stop(key string) error
	Control(ctx context.Context, fam int, iface, flag string) error
	HasIface(name string) bool
	// IfIndex is an interface's index now, 0 while it's not there, and StartedOn the one an
	// instance started on, 0 if not known.
	IfIndex(name string) int
	StartedOn(key string) int
	Defaults() map[string]bool
	ReadLog(key string, off int64) ([]string, int64)
	LeaseFile(iface string, fam int) []byte
	WriteDUID(duid string) error
	ReadDUID() string
	// Quiet marks an instance about to end on purpose, so its exit isn't news.
	Quiet(key string)
}

// Subsystem is the DHCP clients' subsystem.
type Subsystem struct {
	o       Options
	rt      *wan.Runtime
	Clients *Clients
	proc    Proc
	mu      sync.Mutex
	last    Desired
	aliases AliasSink
	synced  map[string][]string
}

// New makes the subsystem, and registers the clients with the runtime.
func New(rt *wan.Runtime, o Options) (*Subsystem, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	dir, err := store.OpenDir(filepath.Join(o.Root, "dhcp"))
	if err != nil {
		return nil, err
	}
	cl, err := NewClients(rt, dir, o.Log)
	if err != nil {
		return nil, err
	}
	// Without this the delegation check against the kernel's prefixes (A-2440) and the alarm for an advertised
	// prefix over a network the box has read nothing: found in the lab, the reader was an option nobody passed on
	// (A-4015).
	if o.Kernel != nil {
		cl.SetKernel(o.Kernel)
	}
	s := &Subsystem{o: o, rt: rt, Clients: cl}
	if o.OnExit == nil {
		s.o.OnExit = func(key string) {
			o.Log.Warn("dhcpcd stopped by itself, starting it again", "instance", key)
			rt.Kick("dhcpcd " + key + " stopped")
		}
	}
	if o.Proc == nil {
		s.proc = newProc(s.o)
	} else {
		s.proc = o.Proc
	}
	if err := os.MkdirAll(o.Paths.RunDir, 0o700); err != nil {
		return nil, err
	}
	rt.Add(cl)
	rt.Hooks.Handle("dhcpcd", cl.Hook)
	rt.SetPrefixOn(cl.PrefixOn)
	return s, nil
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "dhcp-client" }

// DependsOn implements recon.Subsystem: dhcpcd needs its interface, and the IP settings that
// say whether the kernel takes router advertisements on it.
func (s *Subsystem) DependsOn() []string { return []string{"links", "ipsettings"} }

// Desired implements recon.Subsystem. The instances are kept for the loop that keeps each delegated
// prefix in its aliases, the log reader and Actual only when the build is the running config's: a dry
// run or a refused commit's must not move a prefix between aliases (A-4002).
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	d := DesiredFor(e, s.o.Paths)
	if e.Running {
		s.mu.Lock()
		s.last = d
		s.mu.Unlock()
	}
	return d, nil
}

// Running is one instance as it is.
type Running struct {
	PID    int
	Config string
	// On is the index of the interface it started on, 0 if not known.
	On int
}

// Actual is the instances running, and the interfaces there are, with their indexes.
type Actual struct {
	Instances map[string]Running
	Ifaces    map[string]bool
	Index     map[string]int
	// Leased are the clients with a lease on record.
	Leased map[string]bool
}

// Actual implements recon.Subsystem. It reads its own pid files and config files.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	a := &Actual{Instances: map[string]Running{}, Ifaces: map[string]bool{}}
	files, _ := filepath.Glob(filepath.Join(s.o.Paths.RunDir, "dhcpcd-*.pid"))
	for _, f := range files {
		base := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "dhcpcd-"), ".pid")
		i := strings.LastIndex(base, "-")
		if i < 0 {
			continue
		}
		key := base[:i] + "/" + base[i+1:]
		pid, ok := s.proc.Running(key)
		if !ok {
			continue
		}
		conf, err := os.ReadFile(s.o.Paths.ConfFile(key) + ".want")
		if err != nil {
			conf, _ = os.ReadFile(s.o.Paths.ConfFile(key))
		}
		a.Instances[key] = Running{PID: pid, Config: string(conf), On: s.proc.StartedOn(key)}
	}
	a.Index = map[string]int{}
	s.mu.Lock()
	for _, in := range s.last.Instances {
		a.Ifaces[in.Iface] = s.proc.HasIface(in.Iface)
		a.Index[in.Iface] = s.proc.IfIndex(in.Iface)
		if !in.Tether && s.o.Unclaimed != nil && a.Ifaces[in.Iface] && s.o.Unclaimed(in.Iface) {
			a.Ifaces[in.Iface], a.Index[in.Iface] = false, 0 // a phone no tether row has is not this client's interface
		}
	}
	s.mu.Unlock()
	if s.Clients != nil {
		a.Leased = s.Clients.Leased()
	}
	return a, nil
}

type opData struct {
	Do string // start, restart, stop, forget
	In Instance
	// Keep says a stop keeps the lease on record: the client is held, not removed (A-3612).
	Keep bool
}

// Plan implements recon.Subsystem. Pure. An instance waits while its interface isn't there, as
// a PPP session's isn't between sessions, and starts when it appears.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(Desired)
	a, _ := actual.(*Actual)
	if a == nil {
		a = &Actual{Instances: map[string]Running{}, Ifaces: map[string]bool{}}
		for _, in := range d.Instances {
			a.Ifaces[in.Iface] = true
		}
	}
	var out []recon.Op
	keys := make([]string, 0, len(d.Instances))
	for k := range d.Instances {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		in := d.Instances[k]
		if _, known := a.Ifaces[in.Iface]; !known && s.proc != nil {
			// Actual looks at the running config's interfaces; a client a commit adds is looked up here.
			a.Ifaces[in.Iface] = s.proc.HasIface(in.Iface) && (in.Tether || s.o.Unclaimed == nil || !s.o.Unclaimed(in.Iface))
		}
		run, there := a.Instances[k]
		switch {
		case !there && a.Ifaces[in.Iface]:
			out = append(out, recon.Op{Kind: "start", Object: "dhcpcd " + k, Impact: schema.Live, Data: opData{Do: "start", In: in}})
		case there && in.Tether && !a.Ifaces[in.Iface]:
			// A USB tether's interface is gone: unplugged, or named back as a phone no row matches. A
			// dhcpcd left running would follow the device by its index, so it stops, and starts when
			// the interface is there again (A-3115).
			out = append(out, recon.Op{Kind: "stop", Object: "dhcpcd " + k, Detail: "its USB tether is not there. It starts again when it is", Impact: schema.Live,
				Data: opData{Do: "stop", In: in}})
		case there && run.Config != in.Config:
			out = append(out, recon.Op{Kind: "restart", Object: "dhcpcd " + k, Detail: "its file changed. The lease is kept, and nothing is released", Impact: schema.Restart, Data: opData{Do: "restart", In: in}})
		case there && run.On != 0 && a.Index[in.Iface] != 0 && run.On != a.Index[in.Iface]:
			// dhcpcd lets go of an interface that goes, and doesn't take up the one made in its
			// place, as a PPP session's is on every reconnect: measured on 10.5.2.
			out = append(out, recon.Op{Kind: "restart", Object: "dhcpcd " + k, Detail: "its interface was made again. The lease is kept, and nothing is released", Impact: schema.Live, Data: opData{Do: "restart", In: in}})
		}
	}
	var gone []string
	for k := range a.Instances {
		if _, want := d.Instances[k]; !want {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)
	for _, k := range gone {
		iface, fam := SplitKey(k)
		detail := "with no release. Its lease is dropped from the record"
		if d.Held[k] {
			detail = "with no release, while it is held. Its lease stays on record until its own end"
		}
		out = append(out, recon.Op{Kind: "stop", Object: "dhcpcd " + k, Detail: detail, Remove: true, Impact: schema.Restart,
			Data: opData{Do: "stop", In: Instance{Key: k, Iface: iface, Fam: fam}, Keep: d.Held[k]}})
	}
	// A client that went with no dhcpcd running (its interface was not there) still has its lease
	// dropped by the running config's apply (A-3612).
	var forget []string
	for k := range a.Leased {
		if _, want := d.Instances[k]; !want && !d.Held[k] {
			if _, running := a.Instances[k]; !running {
				forget = append(forget, k)
			}
		}
	}
	sort.Strings(forget)
	for _, k := range forget {
		iface, fam := SplitKey(k)
		out = append(out, recon.Op{Kind: "forget", Object: "dhcp lease " + k, Detail: "its client was removed or disabled", Remove: true, Impact: schema.Live,
			Data: opData{Do: "forget", In: Instance{Key: k, Iface: iface, Fam: fam}}})
	}
	return out
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	var errs []error
	for _, op := range ops {
		od := op.Data.(opData)
		switch od.Do {
		case "stop":
			errs = append(errs, s.proc.Stop(od.In.Key))
			os.Remove(s.o.Paths.ConfFile(od.In.Key))
			os.Remove(s.o.Paths.ConfFile(od.In.Key) + ".want")
			if !od.Keep && !od.In.Tether {
				// The client was removed or disabled, by the config being applied (A-3612). A held
				// client keeps its lease (A-3612); a tether's stop is its device going, not its row.
				s.Clients.Drop(od.In.Key, s.rt.Now())
			}
		case "forget":
			s.Clients.Drop(od.In.Key, s.rt.Now())
		case "start", "restart":
			if od.Do == "restart" {
				if err := s.proc.Stop(od.In.Key); err != nil {
					errs = append(errs, err)
					continue
				}
			}
			if err := s.writeDUID(od.In); err != nil {
				errs = append(errs, err)
			}
			if err := s.writeConf(od.In); err != nil {
				errs = append(errs, err)
				continue
			}
			errs = append(errs, s.proc.Start(od.In))
		}
	}
	return errors.Join(errs...)
}

// writeConf writes an instance's file, with each secret's value in place of its reference, readable
// by root alone. What the config asked for, with the references, goes beside it, as that's what's
// compared: the value is never in the plan, the state or a status.
func (s *Subsystem) writeConf(in Instance) error {
	text := in.Config
	for _, ref := range SecretRefs(in.Config) {
		if s.o.Secrets == nil {
			return fmt.Errorf("%s needs a secret, and there's no secret store", in.Key)
		}
		plain, err := s.o.Secrets.Get(ref)
		if err != nil {
			return fmt.Errorf("%s: its secret: %w", in.Key, err)
		}
		if strings.ContainsAny(string(plain), "\n\x00") {
			return fmt.Errorf("%s: its secret can't hold a line break", in.Key)
		}
		text = strings.ReplaceAll(text, secretOpen+ref+secretClose, strconv.Quote(string(plain)))
	}
	if err := os.WriteFile(s.o.Paths.ConfFile(in.Key)+".want", []byte(in.Config), 0o600); err != nil {
		return err
	}
	return os.WriteFile(s.o.Paths.ConfFile(in.Key), []byte(text), 0o600)
}

// writeDUID puts the DUID back before dhcpcd starts: the row's own, or the box's as kept, so a
// wiped dhcpcd directory doesn't change it (RFC 7084 W-5).
func (s *Subsystem) writeDUID(in Instance) error {
	if in.CustomDUID != "" {
		return s.proc.WriteDUID(in.CustomDUID)
	}
	if d := s.Clients.DUID(); d != "" {
		return s.proc.WriteDUID(d)
	}
	return nil
}

// Verify implements recon.Subsystem. An instance not running while its interface is there is
// drift, which the next pass repairs.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	got, _ := s.Actual(ctx)
	a := got.(*Actual)
	var out []recon.Drift
	for k, in := range desired.(Desired).Instances {
		run, there := a.Instances[k]
		switch {
		case !a.Ifaces[in.Iface]:
		case !there:
			out = append(out, recon.Drift{Object: "dhcpcd " + k, Field: "running", Want: "running", Got: "stopped"})
		case run.Config != in.Config:
			out = append(out, recon.Drift{Object: "dhcpcd " + k, Field: "config", Want: "as written", Got: "differs"})
		}
	}
	return out
}

// AliasSink is where a delegated prefix joins firewall aliases: the firewall's dynamic entries.
type AliasSink interface {
	AddDynamic(alias, address, owner string, timeout time.Duration)
	FlushOwner(owner string) int
}

// SetAliases says where prefix-aliases go. Without it, they go nowhere, and status says so.
func (s *Subsystem) SetAliases(a AliasSink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aliases = a
}

// syncAliases puts each delegated prefix in its prefix-aliases, as a dynamic entry owned by its
// client that lapses with the delegation, and takes it out when it's replaced or lost.
func (s *Subsystem) syncAliases(now time.Time) {
	s.mu.Lock()
	sink, insts := s.aliases, s.last.Instances
	s.mu.Unlock()
	if sink == nil {
		return
	}
	seen := map[string]bool{}
	for key, in := range insts {
		if in.Fam != 6 {
			continue
		}
		owner := "/ipv6/dhcp-client " + in.Iface
		seen[owner] = true
		cl, _ := s.Clients.Snapshot(key)
		var want []string
		var until time.Time
		if cl.L6 != nil && cl.L6.Prefix.IsValid() {
			_, until = cl.L6.PrefixEnds()
			if now.Before(until) {
				for _, a := range in.Aliases {
					want = append(want, a+" "+cl.L6.Prefix.String())
				}
			}
		}
		sort.Strings(want)
		// The entry's end is part of what was synced: a renewal moves the end of the valid lifetime and
		// changes nothing else, and an entry left with its first end lapses while the delegation is
		// held.
		if len(want) > 0 {
			want = append(want, "until "+until.UTC().Format(time.RFC3339))
		}
		was := s.synced[owner]
		if strings.Join(want, ",") == strings.Join(was, ",") {
			continue
		}
		// A renewal that moves the end alone replaces each entry in place: a flush before it would leave a
		// moment with the alias missing the prefix, which a rule that drops by the alias passes and one
		// that accepts by it drops. Only a changed set of prefixes flushes.
		if !slices.Equal(withoutEnd(want), withoutEnd(was)) {
			sink.FlushOwner(owner)
		}
		for _, w := range want {
			if strings.HasPrefix(w, "until ") {
				continue
			}
			alias, prefix, _ := strings.Cut(w, " ")
			sink.AddDynamic(alias, prefix, owner, until.Sub(now))
		}
		if s.synced == nil {
			s.synced = map[string][]string{}
		}
		s.synced[owner] = want
	}
	// A client that is disabled or removed is not among the instances: its entries go now, not at the
	// end of the lifetime they were given.
	for owner := range s.synced {
		if !seen[owner] {
			sink.FlushOwner(owner)
			delete(s.synced, owner)
		}
	}
}

// withoutEnd is a synced list without its "until" entry.
func withoutEnd(l []string) []string {
	return slices.DeleteFunc(slices.Clone(l), func(w string) bool { return strings.HasPrefix(w, "until ") })
}

// Run follows the timers, dhcpcd's logs and the default routes, until ctx ends.
func (s *Subsystem) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed := s.Clients.Tick(s.rt.Now())
		s.syncAliases(s.rt.Now())
		s.mu.Lock()
		insts := s.last.Instances
		s.mu.Unlock()
		for k := range insts {
			lines, off := s.proc.ReadLog(k, s.Clients.Offset(k))
			for _, l := range lines {
				s.Clients.LogLine(k, l)
			}
			s.Clients.SetOffset(k, off)
		}
		if d := s.proc.ReadDUID(); d != "" {
			s.Clients.SetDUID(d)
		}
		if n%2 == 0 && s.Clients.SetHasDefault(s.proc.Defaults()) {
			changed = true
		}
		n++
		if changed {
			s.rt.Kick("dhcp-client timers")
		}
	}
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{dschema.DHCP4ClientPath, dschema.DHCP6ClientPath}
}

func at(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func secs(n int64) string { return dur(time.Duration(n) * time.Second) }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	iface := row.Get("interface").Str()
	now := s.rt.Now()
	fam := 4
	if row.Path() == dschema.DHCP6ClientPath {
		fam = 6
	}
	key := Key(iface, fam)
	cl, _ := s.Clients.Snapshot(key)
	out := map[string]any{"status": cl.Status, "last-failure-reason": cl.LastFailure, "options": []string{},
		"refused": s.Clients.Refused(key)}
	switch {
	case !row.Enabled():
		out["status"] = "disabled"
	case !s.proc.HasIface(iface) || s.o.Unclaimed != nil && s.o.Unclaimed(iface):
		out["status"] = "waiting-for-interface"
	case cl.Status == "":
		out["status"] = "searching"
	}
	raw := ParseOptions4(s.proc.LeaseFile(iface, 4))
	if fam == 4 {
		out["client-id-sent"] = clientIDSent(row)
		l := cl.L4
		if l == nil {
			return out, nil
		}
		out["address"] = l.Address.String()
		out["netmask"] = l.Options["subnet_mask"]
		out["gateway"] = joinAddrs(l.Routers)
		out["dhcp-server"] = l.Server
		out["expires-after"] = dur(l.End().Sub(now))
		out["lease-acquired"] = at(l.Start)
		out["lease-time"] = secs(l.LeaseTime)
		out["renew-at"], out["rebind-at"] = at(l.RenewAt()), at(l.RebindAt())
		out["last-renew"] = at(cl.LastRenew)
		out["renew-failures"] = cl.RenewFailures
		out["primary-dns"], out["secondary-dns"] = nth(l.DNS, 0), nth(l.DNS, 1)
		out["primary-ntp"], out["secondary-ntp"] = nth(l.NTP, 0), nth(l.NTP, 1)
		out["options"] = OptionLines(l.Options, raw, 4)
		return out, nil
	}
	out["duid"] = s.Clients.DUID()
	if d := row.Get("custom-duid").Str(); d != "" {
		out["duid"] = strings.ToLower(d)
	}
	out["iaid"] = fmt.Sprintf("%d", IAIDOf(row))
	out["server-address"] = cl.ServerAddr
	out["last-status-code"] = cl.LastStatusCode
	out["last-renew"] = at(cl.LastRenew)
	out["renew-failures"] = cl.RenewFailures
	l := cl.L6
	if l == nil {
		return out, nil
	}
	if l.Addr.IsValid() {
		out["address"] = l.Addr.String()
	}
	if l.Prefix.IsValid() {
		pref, valid := l.PrefixEnds()
		out["prefix"] = l.Prefix.String()
		out["prefix-length"] = fmt.Sprintf("%d", l.Prefix.Bits())
		out["valid-lifetime"] = left6(valid, now)
		out["preferred-lifetime"] = left6(pref, now)
	}
	out["expires-after"] = dur(l.End().Sub(now))
	out["t1"], out["t2"] = secs(l.T1), secs(l.T2)
	out["renew-at"], out["rebind-at"] = at(l.RenewAt()), at(l.RebindAt())
	out["dns-servers"], out["domain-search"], out["ntp-servers"] = nonNil(l.DNS), nonNil(l.Domains), nonNil(l.NTP)
	out["server-duid"] = l.ServerDUID
	out["options"] = OptionLines(l.Options, ParseOptions6(s.proc.LeaseFile(iface, 6)), 6)
	return out, nil
}

func left6(t, now time.Time) string { return dur(pool.Left(t, now)) }

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nth(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return ""
}

func clientIDSent(r schema.EffRow) string {
	switch id := r.Get("client-id").Str(); id {
	case "mac":
		return "type 1, the interface's MAC address"
	case "duid":
		return "RFC 4361: IAID and the box's DUID"
	case "none":
		return "none"
	default:
		return id
	}
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string {
	return []string{dschema.LeaseHistoryPath, dschema.PrefixHistoryPath}
}

// View implements recon.ViewSource: the histories, newest last.
func (s *Subsystem) View(_ context.Context, path string, _ map[string]string) ([]map[string]any, error) {
	h4, h6 := s.Clients.Histories()
	now := s.rt.Now()
	var out []map[string]any
	if path == dschema.LeaseHistoryPath {
		for _, h := range h4 {
			end := h.Ended
			if end.IsZero() {
				end = now
			}
			out = append(out, map[string]any{"interface": h.Interface, "acquired": at(h.Acquired), "ended": at(h.Ended),
				"duration": dur(end.Sub(h.Acquired)), "down-before": dur(h.DownBefore), "end-reason": h.EndReason,
				"address": h.Address, "gateway": h.Gateway, "server": h.Server, "lease-time": secs(h.LeaseTime), "renewals": h.Renewals})
		}
		return out, nil
	}
	for _, h := range h6 {
		end := h.Ended
		if end.IsZero() {
			end = now
		}
		out = append(out, map[string]any{"interface": h.Interface, "prefix": h.Prefix, "pool": h.Pool, "acquired": at(h.Acquired),
			"ended": at(h.Ended), "duration": dur(end.Sub(h.Acquired)), "end-reason": h.EndReason, "t1": secs(h.T1), "t2": secs(h.T2),
			"valid-lifetime": secs(h.VL), "preferred-lifetime": secs(h.PL), "renewals": h.Renewals, "server-duid": h.ServerDUID})
	}
	return out, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{dschema.DHCP4ClientPath, dschema.DHCP6ClientPath}
}

// Action implements recon.ActionSource: renew and release.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	if row == nil {
		return nil, recon.BadArg("selector", "E-DHCP-31", "%s needs a client", name)
	}
	fam := 4
	if path == dschema.DHCP6ClientPath {
		fam = 6
	}
	iface := row.Get("interface").Str()
	key := Key(iface, fam)
	switch name {
	case "renew":
		// dhcpcd -N, -n and a bare command all start a dhcpcd of their own, with the system's
		// default configuration, when the instance isn't running: none is started behind the core.
		if _, up := s.proc.Running(key); !up {
			return nil, fmt.Errorf("no DHCP client is running on %s, so there is nothing to renew", iface)
		}
		before := s.snapshot(key)
		flag, result := renewCommand(before, fam, iface)
		if flag != dhcpcdRenew {
			if err := s.proc.Control(ctx, fam, iface, flag); err != nil {
				return nil, err
			}
			return map[string]any{"result": result}, nil
		}
		// The answer is waited for and said (A-5481): see renewwatch.go.
		var replies <-chan ServerReply
		if w, ok := s.proc.(ReplyWatcher); ok && fam == 4 {
			wctx, cancel := context.WithTimeout(ctx, renewWait+time.Second)
			defer cancel()
			ch, err := w.WatchReplies(wctx, iface)
			if err != nil {
				// Not fatal: the renewal or its silence is still seen through the hook.
				s.Clients.log.Warn("dhcp-client renew: watching for the server's answer", "interface", iface, "error", err)
			} else {
				replies = ch
			}
		}
		if err := s.proc.Control(ctx, fam, iface, flag); err != nil {
			return nil, err
		}
		o, cl, r := s.awaitRenewal(ctx, key, before, replies)
		return map[string]any{"result": renewResult(o, before, cl, r, fam, iface, s.Clients.now()), "outcome": o.String()}, nil
	case "release":
		s.Clients.Releasing(key)
		// dhcpcd -k waits for the instance it signals to end: starting another at once would look
		// to it like one that didn't. The kick after starts it again.
		s.proc.Quiet(key)
		if err := s.release(ctx, key, fam, iface); err != nil {
			return nil, err
		}
		// dhcpcd ends after a release. The next pass starts it again, to ask for a new lease.
		s.rt.Kick("dhcp-client " + key + " released")
		return map[string]any{"result": "released the lease on " + iface}, nil
	}
	return nil, recon.ErrNoAction
}

// dhcpcd's control commands for a Renew (A-5380). -N (--renew) renews the lease held: DHCPv4 enters
// RENEWING (RFC 2131 4.4.5), a REQUEST unicast to the lease's server with ciaddr set to the address,
// and DHCPv6 sends a Renew (RFC 8415 18.2.4) with the server's DUID and the IAs held. dhcpcd's own
// timers then go on as for a renewal at T1: no answer by T2 is a rebind (broadcast REQUEST, or a
// DHCPv6 Rebind) to any server. -n (--rebind) is not a renewal: it reloads the configuration and
// reboots the interface, and on a real line it broadcast a REQUEST with no ciaddr, no
// requested-address and no server id, which the server refused, and the client came back on another
// address. It is kept only for a client that holds no lease, where -N does nothing at all
// (dhcp_renew and dhcp6_renew return with no lease) and starting over is what Renew can do.
const (
	dhcpcdRenew   = "-N"
	dhcpcdRebind  = "-n"
	dhcpcdRelease = "-k"
)

// renewCommand is the dhcpcd command for a Renew of one client, and what the action reports.
func renewCommand(cl Client, fam int, iface string) (flag, result string) {
	switch {
	case fam == 4 && cl.L4 != nil:
		return dhcpcdRenew, "asked " + iface + " to renew its lease of " + cl.L4.Address.Addr().String() + " from " + orUnknown(cl.L4.Server)
	case fam == 6 && cl.L6 != nil:
		return dhcpcdRenew, "asked " + iface + " to renew its DHCPv6 lease from the server it came from"
	}
	return dhcpcdRebind, iface + " holds no lease to renew, so it was asked to start asking for one now"
}

func (o renewOutcome) String() string {
	return [...]string{"renewed", "refused", "dropped", "unanswered"}[o]
}

// renewResult is what a Renew says once it has its answer.
func renewResult(o renewOutcome, before, cl Client, r ServerReply, fam int, iface string, now time.Time) string {
	what := iface + "'s DHCPv6 lease"
	if fam == 4 && before.L4 != nil {
		what = iface + "'s lease of " + before.L4.Address.Addr().String()
	}
	switch o {
	case renewRenewed:
		if fam == 4 && cl.L4 != nil {
			return "renewed " + what + " from " + orUnknown(cl.L4.Server) + "; the next renewal is due in " + dur(cl.L4.RenewAt().Sub(now))
		}
		return "renewed " + what
	case renewRefused:
		srv := r.Server
		if srv == "" {
			srv = "the server"
		}
		out := "the server " + srv + " refused the renewal of " + what
		if r.Message != "" {
			out += " (" + r.Message + ")"
		}
		if cl.L4 != nil {
			out += ". The address is kept while the lease lasts, " + dur(cl.L4.End().Sub(now)) + " more, and the client asks any server when it rebinds"
		}
		return out
	case renewDropped:
		why := cl.LastFailure
		if why == "" {
			why = "the lease ended"
		}
		return "the renewal of " + what + " failed (" + why + "): the client let the lease go and is asking for a new one"
	}
	out := "asked for a renewal of " + what + ", and no answer came in " + dur(renewWait)
	if fam == 4 && cl.L4 != nil {
		out += ". The client keeps trying; the lease lasts " + dur(cl.L4.End().Sub(now)) + " more"
	}
	return out
}

func orUnknown(s string) string {
	if s == "" {
		return "its server"
	}
	return s
}

// snapshot is one client's state, or nothing when there is no shared state.
func (s *Subsystem) snapshot(key string) Client {
	if s.Clients == nil {
		return Client{}
	}
	cl, _ := s.Clients.Snapshot(key)
	return cl
}

// releaseWait is how long a release may take to end dhcpcd, after dhcpcd -k has given up waiting.
// dhcpcd -k waits about 30 s, and a DHCPv6 release that the server does not answer is repeated
// (RFC 8415, REL_MAX_RC) for longer: measured 36 s with the server gone (N-28).
var releaseWait = 90 * time.Second

// release asks dhcpcd to release the lease and end. dhcpcd -k stops waiting before dhcpcd has
// finished sending a release the server does not answer, and then fails with "failed to exit" while
// dhcpcd goes on and ends by itself. That is a slow release, not a failed one, so the instance is
// waited for here. If it is still there after releaseWait, or the instance was never running,
// the failure is returned with what dhcpcd said and how long it was waited for: nothing is hidden,
// and a running dhcpcd is not killed.
func (s *Subsystem) release(ctx context.Context, key string, fam int, iface string) error {
	pid, was := s.proc.Running(key)
	err := s.proc.Control(ctx, fam, iface, dhcpcdRelease)
	if err == nil || !was {
		return err
	}
	deadline := time.NewTimer(releaseWait)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if now, up := s.proc.Running(key); !up || now != pid {
			return nil
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return fmt.Errorf("%w; dhcpcd (pid %d) was still releasing when the request ended", err, pid)
		case <-deadline.C:
			return fmt.Errorf("%w; dhcpcd (pid %d) was still running %s later, so the release did not finish", err, pid, releaseWait)
		}
	}
}
