package tool

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	tschema "flintwall.org/flintwall/internal/schema/tool"
	"flintwall.org/flintwall/internal/termsafe"
	"flintwall.org/flintwall/internal/traffic"
)

// /tool/traffic (A-1537). A helper process, `flintwalld traffic`, reads the packets as the capture user and
// sends one JSON table per interval. The core does not parse a packet: it validates the settings, puts
// the start on record, runs the helper, and checks every table before it shows it, because a helper
// that a hostile packet has taken over is no more to be trusted than the network.

const (
	maxTableBytes = 4 << 20
	maxTableFlows = 10000
)

func (s *Subsystem) self() (string, error) {
	if s.o.Self != "" {
		return s.o.Self, nil
	}
	return os.Executable()
}

// trafficSpec reads the arguments into the helper's settings.
func trafficSpec(args map[string]any) (traffic.Spec, error) {
	sp := traffic.Spec{Interface: str(args, "interface"), Src: str(args, "src-address"), Dst: str(args, "dst-address"), Either: str(args, "address"),
		Family: str(args, "family"), Direction: str(args, "direction"), IPProtocol: str(args, "ip-protocol"), Port: num(args, "port", 0),
		MACProtocol: str(args, "mac-protocol"), MaxFlows: num(args, "max-flows", traffic.DefaultMaxFlows), GroupBy: strList(args, "group-by")}
	if has(args, "vlan-id") {
		sp.VLANID, sp.HasVLAN = num(args, "vlan-id", 0), true
	}
	if has(args, "dscp") {
		sp.DSCP, sp.HasDSCP = num(args, "dscp", 0), true
	}
	iv := dur(args, "interval", time.Second)
	du := dur(args, "duration", tschema.CaptureDefaultDuration)
	if iv < time.Second || iv > 10*time.Second || iv%time.Second != 0 {
		return sp, recon.BadArg("interval", "E-TOOL-3", "interval is 1 to 10 whole seconds")
	}
	if du < time.Second || du > tschema.CaptureMaxDuration {
		return sp, recon.BadArg("duration", "E-TOOL-3", "duration is 1 second to 1 hour")
	}
	sp.Interval, sp.Duration = int(iv/time.Second), int(du/time.Second)
	if sp.MaxFlows < 10 || sp.MaxFlows > traffic.DefaultMaxFlows*10 {
		return sp, recon.BadArg("max-flows", "E-TOOL-3", "max-flows is 10 to 10000")
	}
	if _, err := traffic.NewFilter(sp); err != nil {
		return sp, filterRefusal(err)
	}
	return sp, nil
}

// filterRefusal says which argument the traffic filter refused, from the words the filter leads with.
func filterRefusal(err error) error {
	msg := err.Error()
	if rest, ok := strings.CutPrefix(msg, "E-TRAFFIC-2: "); ok {
		return recon.BadArg("address", "E-TRAFFIC-2", "E-TRAFFIC-2: %s", rest)
	}
	if i := strings.Index(msg, ": "); i > 0 && !strings.Contains(msg[:i], " ") {
		return recon.BadArg(msg[:i], "E-TOOL-3", "%s", msg)
	}
	switch {
	case strings.HasPrefix(msg, "family "):
		return recon.BadArg("family", "E-TOOL-3", "%s", msg)
	case strings.HasPrefix(msg, "direction "):
		return recon.BadArg("direction", "E-TOOL-3", "%s", msg)
	case strings.HasPrefix(msg, "port, "):
		return recon.BadArg("port", "E-TOOL-3", "%s", msg)
	}
	return recon.BadArg("filter", "E-TOOL-3", "%s", msg)
}

func (s *Subsystem) traffic(ctx context.Context, args map[string]any, m *runMeta) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	sp, err := trafficSpec(args)
	if err != nil {
		return nil, err
	}
	if _, err := net.InterfaceByName(sp.Interface); err != nil {
		return nil, recon.BadArg("interface", "E-TRAFFIC-1", "E-TRAFFIC-1: there is no interface %s", sp.Interface)
	}
	s.mu.Lock()
	m.Iface = sp.Interface
	s.mu.Unlock()
	if s.o.CaptureUser == "" && !s.o.RunAsSelf {
		return nil, recon.Refused("E-TRAFFIC-4", "E-TRAFFIC-4: there is no capture user on this box, so a traffic run can't run with less than the core's rights")
	}
	cred, err := s.captureCred()
	if err != nil {
		var se *recon.StateError
		if errors.As(err, &se) {
			return nil, recon.Refused("E-TRAFFIC-4", "%s", strings.Replace(se.Msg, "E-CAPTURE-7", "E-TRAFFIC-4", 1))
		}
		return nil, errors.New(strings.Replace(err.Error(), "E-CAPTURE-7", "E-TRAFFIC-4", 1))
	}
	self, err := s.self()
	if err != nil {
		return nil, fmt.Errorf("E-TRAFFIC-4: the traffic helper can't be found: %v", err)
	}
	command := "traffic " + describeSpec(sp)
	if env == nil || env.Audit == nil {
		return nil, errors.New("the audit log is not reachable, so the traffic run is not started")
	}
	if err := env.Audit("tool.traffic.start", tschema.TrafficPath, command); err != nil {
		return nil, fmt.Errorf("the audit log can't be written, so the traffic run is not started: %v", err)
	}
	in, _ := json.Marshal(sp)

	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	cmd := exec.CommandContext(runCtx, self, append([]string{"traffic"}, s.o.SelfArgs...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	cmd.Cancel = func() error { stdin.Close(); return nil } // closing stdin is how the helper is told to stop
	cmd.WaitDelay = interruptWait
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr limitedBuf
	cmd.Stderr = &stderr
	s.drop(cmd, cred)
	if err := cmd.Start(); err != nil {
		s.trafficAudit(env, "tool.traffic.stop", fmt.Sprintf("run of %s on %s did not start: %v", m.User, sp.Interface, err))
		return nil, fmt.Errorf("the traffic helper can't be started: %v", err)
	}
	niceDown(cmd.Process.Pid)
	stdin.Write(append(in, '\n'))

	var last *traffic.Table
	var bad string
	tables := 0
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), maxTableBytes)
	for sc.Scan() {
		t, err := decodeTable(sc.Bytes())
		if err != nil && ctx.Err() != nil {
			break // stopped mid-line: the helper was killed while it wrote
		}
		if err != nil {
			bad = err.Error()
			cancelRun(errors.New(bad))
			break
		}
		tables++
		last = t
		for _, l := range tableText(t) {
			recon.Emit(ctx, map[string]any{"text": l})
		}
		recon.Emit(ctx, map[string]any{"table": t})
	}
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) && bad == "" {
		bad = "the helper sent a line that is too long to be a table"
		cancelRun(errors.New(bad))
	}
	// Drain what is left so the helper can end.
	io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()

	why := "duration"
	switch {
	case bad != "":
		why = "error"
	case ctx.Err() != nil && errors.Is(context.Cause(ctx), errStopped):
		why = "stop"
	case ctx.Err() != nil:
		why = "caller-gone"
	case waitErr != nil:
		why = "error"
	}
	out := map[string]any{"command": command, "stopped-by": why, "tables": tables}
	if last != nil {
		// What the status keeps is the totals: no address, no port, no flow.
		out["total"] = totalsText(last.Total)
		out["other"] = totalsText(last.Other)
		out["flows-folded"] = last.FlowsFolded
		out["dropped-by-kernel"] = int(last.DroppedByKernel)
		out["malformed"] = int(last.Malformed)
	}
	if why == "error" {
		msg := bad
		if msg == "" {
			msg = strings.TrimSpace(stderr.String())
		}
		if msg == "" && waitErr != nil {
			msg = waitErr.Error()
		}
		out["error"] = termsafe.Clean(clip(msg))
	}
	if !recon.Streaming(ctx) && last != nil {
		out["table"] = last // for a caller that did not watch; remember() leaves it out of the status
	}
	s.trafficAudit(env, "tool.traffic.stop", fmt.Sprintf("run of %s on %s%s: %s, %d tables", m.User, sp.Interface, stoppedBy(s, m), why, tables))
	return out, nil
}

func stoppedBy(s *Subsystem, m *runMeta) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.Stopper != "" {
		return ", stopped by " + m.Stopper
	}
	return ""
}

func (s *Subsystem) trafficAudit(env *recon.ActionEnv, event, detail string) {
	if env != nil && env.Audit != nil {
		if err := env.Audit(event, tschema.TrafficPath, detail); err != nil {
			s.o.Log.Error("the audit log can't be written", "event", event, "err", err)
		}
	}
}

func describeSpec(sp traffic.Spec) string {
	b, _ := json.Marshal(sp)
	return string(b)
}

// decodeTable reads one table from the helper and checks it. A helper that sends something else has
// been broken, or taken over: the run ends with the reason.
func decodeTable(b []byte) (*traffic.Table, error) {
	var t traffic.Table
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("the helper sent a table that can't be read: %v", err)
	}
	if dec.More() {
		return nil, errors.New("the helper sent more than one table in a line")
	}
	if len(t.Flows) > maxTableFlows {
		return nil, errors.New("the helper sent a table with more flows than max-flows allows")
	}
	neg := func(v ...int64) bool {
		for _, x := range v {
			if x < 0 {
				return true
			}
		}
		return false
	}
	for _, tot := range []traffic.Totals{t.Total, t.Other} {
		if neg(tot.TX, tot.RX, tot.TXPackets, tot.RXPackets) {
			return nil, errors.New("the helper sent a negative rate")
		}
	}
	if neg(t.DroppedByKernel, t.Malformed, t.Fragments, t.Panics) || t.FlowsFolded < 0 || t.FlowsHeld < 0 {
		return nil, errors.New("the helper sent a negative count")
	}
	for i := range t.Flows {
		f := &t.Flows[i]
		if neg(f.TX, f.RX, f.TXPackets, f.RXPackets) || f.SrcPort < 0 || f.SrcPort > 65535 || f.DstPort < 0 || f.DstPort > 65535 {
			return nil, errors.New("the helper sent a flow with a number out of range")
		}
		for _, a := range []*string{&f.SrcAddress, &f.DstAddress} {
			if *a != "" {
				if _, err := netip.ParseAddr(*a); err != nil {
					return nil, errors.New("the helper sent a flow with an address that is not one")
				}
			}
		}
		for _, p := range []*string{&f.Family, &f.IPProtocol, &f.MACProtocol, &f.FirstSeen} {
			if len(*p) > 32 {
				return nil, errors.New("the helper sent a flow with a name that is too long")
			}
			*p = termsafe.Clean(*p)
		}
	}
	return &t, nil
}

func totalsText(t traffic.Totals) string {
	return fmt.Sprintf("tx %s rx %s, %d + %d packets/s", bits(t.TX), bits(t.RX), t.TXPackets, t.RXPackets)
}

func bits(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2f Gbps", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.2f Mbps", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.2f kbps", float64(n)/1e3)
	}
	return fmt.Sprintf("%d bps", n)
}

// tableText shows a table as a person reads it.
func tableText(t *traffic.Table) []string {
	out := []string{fmt.Sprintf("%-40s %-40s %-8s %-6s %-6s %12s %12s", "SRC", "DST", "PROTO", "SPORT", "DPORT", "TX", "RX")}
	for _, f := range t.Flows {
		out = append(out, fmt.Sprintf("%-40s %-40s %-8s %-6s %-6s %12s %12s", orDash(f.SrcAddress), orDash(f.DstAddress), orDash(f.IPProtocol), portText(f.SrcPort), portText(f.DstPort), bits(f.TX), bits(f.RX)))
	}
	if t.FlowsFolded > 0 {
		out = append(out, fmt.Sprintf("%d more flows folded: tx %s rx %s", t.FlowsFolded, bits(t.Other.TX), bits(t.Other.RX)))
	}
	out = append(out, fmt.Sprintf("total: tx %s rx %s, %d flows held, %d dropped by the kernel, %d malformed", bits(t.Total.TX), bits(t.Total.RX), t.FlowsHeld, t.DroppedByKernel, t.Malformed), "")
	return out
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func portText(p int) string {
	if p == 0 {
		return "-"
	}
	return fmt.Sprint(p)
}
