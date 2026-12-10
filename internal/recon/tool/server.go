package tool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	nft "flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	tschema "flintwall.org/flintwall/internal/schema/tool"
)

// toolComment marks the accept, so a listing shows what it's for.
const toolComment = "tool:bandwidth-server"

// listenWait is how long iperf3 has to start listening before it's given up on.
const listenWait = 5 * time.Second

// bandwidthServer is /tool/bandwidth-server run (A-520): one iperf3 server in the foreground of
// whoever asked, printing what iperf3 prints, until it's stopped or its caller goes. The port is
// opened only once iperf3 is listening on it, and closed however the run ends. A UDP port something
// else holds is refused, as is a TCP one, which iperf3 can't bind, so the accept can only ever reach
// iperf3.
func (s *Subsystem) bandwidthServer(ctx context.Context, e *schema.Effective, args map[string]any) (map[string]any, error) {
	maxRun, noEnd, err := serverMaxRun(args)
	if err != nil {
		return nil, err
	}
	// A run has an end unless max-run=unlimited says otherwise: it holds a port open in the firewall, so a
	// watched run that is never stopped must not last for ever by default (A-520).
	ctx, endCap := serverRunContext(ctx, maxRun, noEnd)
	defer endCap()
	port := num(args, "port", 5201)
	if port < 1 || port > 65535 {
		return nil, recon.BadArg("port", "E-TOOL-3", "port %d is not a port", port)
	}
	if port < 1024 {
		return nil, recon.BadArg("port", "E-TOOL-3", "port %d is below 1024, and the bandwidth server runs unprivileged and can't listen there: pick a higher port", port)
	}
	cred, err := s.bandwidthCred()
	if err != nil {
		return nil, err
	}
	src, err := serverSource(str(args, "source"))
	if err != nil {
		return nil, err
	}
	scope, err := serverScopeOf(e, args)
	if err != nil {
		return nil, err
	}
	bin, err := look(s.o.Iperf3)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.serverOn {
		s.mu.Unlock()
		return nil, recon.Refused("E-TOOL-7", "a bandwidth server is running already, and there is one at a time: stop it first")
	}
	s.serverOn = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.serverOn = false
		s.mu.Unlock()
	}()
	if err := portsFree(port); err != nil {
		return nil, err
	}
	argv := []string{"-s", "-p", strconv.Itoa(port), "--forceflush"}
	cmd := exec.CommandContext(ctx, bin, argv...)
	interrupt(cmd)
	s.dropPlain(cmd, cred)
	stdout, stderr := serverBuffers()
	cmd.Stdout, cmd.Stderr = live(ctx, stdout), live(ctx, stderr)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("iperf3 didn't start: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	// The port opens once iperf3 holds it, and not before.
	if err := waitListening(ctx, port, exited); err != nil {
		if !errors.Is(err, errEnded) {
			_ = cmd.Process.Kill()
			<-exited
		}
		return nil, fmt.Errorf("iperf3 isn't listening on port %d, so the port was not opened: %v: %s", port, err,
			strings.TrimSpace(firstNonEmpty(stderr.String(), stdout.String())))
	}
	rule := portRule(port, src, scope.Ifaces)
	if err := s.openPort(ctx, rule); err != nil {
		_ = cmd.Process.Kill()
		<-exited
		return nil, err
	}
	// Closed however this ends, and not by a context that has been cancelled.
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.closePort(cctx); err != nil {
			s.o.Log.Error("closing the bandwidth server's port failed, and it may still be open until the next check", "port", port, "err", err)
		} else {
			s.o.Log.Info("bandwidth server stopped, and its port closed", "port", port)
		}
	}()
	notice := serverNotice(port, src, scope, maxRun, noEnd)
	limit := schema.FormatDuration(maxRun)
	if noEnd {
		limit = "unlimited"
	}
	s.o.Log.Info("bandwidth server started, and its port opened", "port", port, "source", src.String(), "zone", scope.Zone, "interfaces", scope.Ifaces, "max-run", limit)
	command := "iperf3 " + shell(argv)
	s.mu.Lock()
	s.last[tschema.ServerPath] = map[string]any{"status": "running", "port": port, "source": map[bool]string{true: src.String(), false: ""}[src.IsValid()], "zone": scope.Zone, "in-interface": scope.Iface, "max-run": limit, "rule": rule, "command": command}
	s.mu.Unlock()
	recon.Emit(ctx, map[string]any{"text": notice})
	runErr := <-exited
	out := map[string]any{"command": command, "status": "stopped", "port": port, "source": "", "zone": scope.Zone, "in-interface": scope.Iface, "max-run": limit, "rule": ""}
	if src.IsValid() {
		out["source"] = src.String()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		out["messages"] = []string{context.Cause(ctx).Error() + ", and its port is closed"}
	}
	if ctx.Err() == nil {
		// iperf3 ended by itself, which a server doesn't do unless something is wrong.
		out["status"] = "failed"
		msg := strings.TrimSpace(stderr.String())
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		out["messages"] = []string{"iperf3 ended by itself: " + firstNonEmpty(msg, "with no message")}
	}
	return out, nil
}

// serverBuffers are where a bandwidth server's output is kept, for an error message: the end of it only.
// iperf3 prints a line for each stream each second of every test a client runs, for as long as the
// server runs (up to a year, or with no end), and the port is open to any host the source allows.
func serverBuffers() (stdout, stderr *tailBuffer) {
	return &tailBuffer{max: maxKept}, &tailBuffer{max: maxKept}
}

// serverContext gives a server run an end at most max away, or keeps the one it has if that is
// sooner.
func serverContext(ctx context.Context, max time.Duration) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= max {
		return ctx, func() {}
	}
	return context.WithTimeoutCause(ctx, max, fmt.Errorf("a bandwidth server runs for at most %s", max))
}

// serverSource reads source: an address, which is that one host, or a prefix.
func serverSource(v string) (netip.Prefix, error) {
	if v == "" {
		return netip.Prefix{}, nil
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, recon.BadArg("source", "E-TOOL-3", "source %q is not an address or a prefix", v)
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// portsFree checks nothing else holds the port, on TCP or UDP, before iperf3 is started. The accept
// opens both, so a service on either, such as sshd on TCP 22 or NTP on UDP 123, would be reachable
// through it. iperf3 binds only TCP until a UDP test starts, and the wait for it to listen can't tell
// its listener from another's.
func portsFree(port int) error {
	l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return recon.BadArg("port", "E-TOOL-5", "port %d is in use on TCP by something else here, and opening it would let that be reached: pick another port", port)
	}
	l.Close()
	c, err := net.ListenPacket("udp", ":"+strconv.Itoa(port))
	if err != nil {
		return recon.BadArg("port", "E-TOOL-5", "port %d is in use on UDP by something else here, and opening it would let that be reached: pick another port", port)
	}
	c.Close()
	return nil
}

var errEnded = errors.New("it ended")

// waitListening waits for iperf3 to listen on TCP, or to end, which is errEnded.
func waitListening(ctx context.Context, port int, exited <-chan error) error {
	deadline := time.NewTimer(listenWait)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if listening(port) {
			return nil
		}
		select {
		case err := <-exited:
			return fmt.Errorf("%w (%v)", errEnded, err)
		case <-ctx.Done():
			return errors.New("stopped before it was listening")
		case <-deadline.C:
			return fmt.Errorf("nothing after %s", listenWait)
		case <-tick.C:
		}
	}
}

// portRule is the one accept: iperf3's port, TCP and UDP, from the source when there is one and
// arriving on the given interfaces when there are any, counted so a listing shows what it let in.
// iifname holds for IPv4 and IPv6 alike, so a zone limits both families.
func portRule(port int, src netip.Prefix, ifaces []string) string {
	from := ""
	if len(ifaces) > 0 {
		q := make([]string, len(ifaces))
		for i, n := range ifaces {
			q[i] = strconv.Quote(n)
		}
		from = "iifname { " + strings.Join(q, ", ") + " } "
	}
	if src.IsValid() {
		if src.Addr().Is4() {
			from += "ip saddr " + src.String() + " "
		} else {
			from += "ip6 saddr " + src.String() + " "
		}
	}
	return fmt.Sprintf("%smeta l4proto { tcp, udp } th dport %d counter accept comment %q", from, port, toolComment)
}

// serverScope is where the server's port is open to: a zone's interfaces, one interface, or (zero
// value) every interface the firewall has.
type serverScope struct {
	Zone, Iface string
	Ifaces      []string
	// Zones are the zones the default reaches: with no source, zone or in-interface, every enabled
	// zone that is not WAN-role (A-2062). Empty for any other scope.
	Zones []string
}

// serverScopeOf reads zone and in-interface from the run's arguments. A zone is looked up in the
// running configuration when the run starts, and the rule names its interfaces then; a zone changed
// during the run changes nothing until the next one. A zone that is not there, is disabled or has no
// interfaces is refused, as a rule that matched nothing would say "open" and be closed.
func serverScopeOf(e *schema.Effective, args map[string]any) (serverScope, error) {
	zone, iface := str(args, "zone"), str(args, "in-interface")
	switch {
	case zone != "" && iface != "":
		return serverScope{}, recon.BadArg("zone", "E-TOOL-1", "give zone or in-interface, not both")
	case iface != "":
		return serverScope{Iface: iface, Ifaces: []string{iface}}, nil
	case zone == "" && str(args, "source") != "":
		// A source limits who, on every interface: the caller named who, so where is left as it was.
		return serverScope{}, nil
	case zone == "" && e == nil:
		return serverScope{}, recon.Unavailable("E-TOOL-10", "the running configuration isn't available, so the zones the port would be open to can't be read: give zone, in-interface or source")
	case zone == "":
		return defaultScope(e)
	case e == nil:
		return serverScope{}, recon.Unavailable("E-TOOL-10", "the running configuration isn't available, so the zone's interfaces can't be read")
	}
	for _, r := range e.Rows(fwschema.ZonePath) {
		if r.Get("name").Str() != zone {
			continue
		}
		if r.Get("disabled").Bool() {
			return serverScope{}, recon.Refused("E-TOOL-9", "zone %s is disabled", zone)
		}
		var ifs []string
		for _, it := range r.Get("interfaces").Items() {
			ifs = append(ifs, it.Str())
		}
		if len(ifs) == 0 {
			return serverScope{}, recon.Refused("E-TOOL-9", "zone %s has no interfaces, so the port would be open to none", zone)
		}
		return serverScope{Zone: zone, Ifaces: ifs}, nil
	}
	return serverScope{}, recon.BadArg("zone", "E-TOOL-5", "there is no zone %s", zone)
}

// defaultScope is where the port is open with nothing limiting it: the interfaces of the enabled
// zones that are not WAN-role, read when the run starts. A test from the WAN side names zone= on
// purpose (A-2062). With no such interface the run is refused, as a rule that matched nothing would
// say open and be open to nobody.
func defaultScope(e *schema.Effective) (serverScope, error) {
	var sc serverScope
	seen := map[string]bool{}
	for _, r := range e.Rows(fwschema.ZonePath) {
		if r.Get("disabled").Bool() || fwschema.RoleOf(r) == fwschema.RoleWAN {
			continue
		}
		has := false
		for _, it := range r.Get("interfaces").Items() {
			has = true
			if n := it.Str(); !seen[n] {
				seen[n] = true
				sc.Ifaces = append(sc.Ifaces, n)
			}
		}
		if has {
			sc.Zones = append(sc.Zones, r.Get("name").Str())
		}
	}
	if len(sc.Ifaces) == 0 {
		return serverScope{}, recon.Refused("E-TOOL-9", "no zone that is not a WAN zone has an interface, so with nothing to limit it the port would be open to none: give zone, in-interface or source")
	}
	return sc, nil
}

// serverMaxRun reads max-run: a duration of a minute or more, or unlimited. Unset is one hour, the cap
// the server had before it was an argument (A-520).
func serverMaxRun(args map[string]any) (d time.Duration, none bool, err error) {
	switch v := str(args, "max-run"); v {
	case "":
		return MaxRun, false, nil
	case "unlimited":
		return 0, true, nil
	default:
		d, err := schema.ParseDuration(v)
		if err != nil || d < time.Minute {
			return 0, false, recon.BadArg("max-run", "E-TOOL-3", "max-run %q is not a duration of a minute or more, or unlimited", v)
		}
		return d, false, nil
	}
}

// serverRunContext is serverContext, or the context as it is for max-run=unlimited.
func serverRunContext(ctx context.Context, max time.Duration, none bool) (context.Context, context.CancelFunc) {
	if none {
		return ctx, func() {}
	}
	return serverContext(ctx, max)
}

// serverNotice is the first thing the run prints: what is open, to whom, where and until when. A port
// that is open to anyone, on every interface, with no end time gets a warning line of its own.
func serverNotice(port int, src netip.Prefix, sc serverScope, max time.Duration, none bool) string {
	who := "anyone"
	if src.IsValid() {
		who = src.String()
	}
	where := "on every interface the firewall has, including the WAN"
	switch {
	case len(sc.Zones) > 0:
		where = fmt.Sprintf("arriving on the zones that are not WAN zones (%s: %s), and not on the WAN", strings.Join(sc.Zones, ", "), strings.Join(sc.Ifaces, ", "))
	case sc.Zone != "":
		where = fmt.Sprintf("arriving on zone %s (%s)", sc.Zone, strings.Join(sc.Ifaces, ", "))
	case len(sc.Ifaces) > 0:
		where = "arriving on interface " + sc.Ifaces[0]
	}
	end := "until this stops, at most " + schema.FormatDuration(max)
	if none {
		end = "with no end time, until this is stopped or its session ends"
	}
	text := fmt.Sprintf("Port %d, TCP and UDP, is open to %s, %s, in the firewall's %s chain, %s.", port, who, where, nft.ToolChain, end)
	// With nothing named the port is open on the zones that are not WAN zones only, so there is no
	// longer a run that is open to anyone on every interface unless a source narrows who (A-2062). A
	// zone that is a WAN zone, named on purpose, is the caller's own choice.
	return text
}

func (s *Subsystem) nftRun(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, s.o.Nft, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %s", firstNonEmpty(strings.TrimSpace(stderr.String()), err.Error()))
	}
	return nil
}

// toolChainRef is the chain, as nft names it.
func toolChainRef() string { return nft.Family + " " + nft.Table + " " + nft.ToolChain }

// openPort replaces whatever is in the tool chain with the one accept, in one transaction.
func (s *Subsystem) openPort(ctx context.Context, rule string) error {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	if err := s.nftRun(ctx, "flush chain "+toolChainRef()+"\nadd rule "+toolChainRef()+" "+rule+"\n"); err != nil {
		return fmt.Errorf("the port couldn't be opened, so the server was not started: %w (the firewall isn't loaded, or has no %s chain)", err, nft.ToolChain)
	}
	return nil
}

func (s *Subsystem) closePort(ctx context.Context) error {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	return s.nftRun(ctx, "flush chain "+toolChainRef()+"\n")
}

// sweep closes a port left open in the tool chain with no server running, as a crash of the core
// would leave, and says so. A firewall that isn't loaded has no chain, and nothing to sweep.
func (s *Subsystem) sweep(ctx context.Context) {
	s.portMu.Lock()
	defer s.portMu.Unlock()
	s.mu.Lock()
	on := s.serverOn
	s.mu.Unlock()
	if on {
		return
	}
	out, err := exec.CommandContext(ctx, s.o.Nft, "list", "chain", nft.Family, nft.Table, nft.ToolChain).Output()
	if err != nil || !strings.Contains(string(out), "accept") {
		return
	}
	if err := s.nftRun(ctx, "flush chain "+toolChainRef()+"\n"); err != nil {
		s.o.Log.Error("a rule is in the tool chain with no tool running, and it couldn't be removed", "err", err, "chain", string(out))
		return
	}
	s.o.Log.Warn("a rule was in the tool chain with no tool running, and has been removed", "chain", string(out))
}
