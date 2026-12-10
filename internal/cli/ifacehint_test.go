package cli

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/testbox"
)

// pppoeStandIn is a PPPoE client's menu, cut down to its key and MTU: the real one needs half the routing schema.
var pppoeStandIn = schema.Object{Path: "/interface/pppoe-client", Title: "PPPoE clients", Kind: schema.Collection, Key: "name", Help: "A stand-in.",
	Fields: []schema.Field{{Name: "name", Type: schema.IfName, Required: true, Help: "The name."}, {Name: "mtu", Type: schema.Int(68, 65535), Default: 1492, Help: "The MTU."}}}

// ifaceView answers /interface as the kernel subsystem does: one row per interface, with its type and owner.
type ifaceView struct{}

func (ifaceView) Name() string                                      { return "ifaceview" }
func (ifaceView) DependsOn() []string                               { return nil }
func (ifaceView) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (ifaceView) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (ifaceView) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (ifaceView) Check(context.Context, []recon.Op) error           { return nil }
func (ifaceView) Apply(context.Context, []recon.Op) error           { return nil }
func (ifaceView) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (ifaceView) ViewPaths() []string                               { return []string{iface.Interface.Path} }
func (ifaceView) View(_ context.Context, _ string, q map[string]string) ([]map[string]any, error) {
	if _, probe := q["probe"]; probe {
		return nil, nil
	}
	row := func(name, typ, owner, dn string) map[string]any {
		r := map[string]any{"name": name, "type": typ, "owner": owner, "running": true, "disabled": false, "mtu": 1500}
		if dn != "" {
			r["default-name"] = dn
		}
		return r
	}
	return []map[string]any{
		row("eth0", "ethernet", "kernel", "eth0"),
		row("wan", "ethernet", "static", "eth2"),
		row("vlan12", "vlan", "static", ""),
		row("lo", "loopback", "kernel", ""),
		row("veth-web", "veth", "container/web", ""),
		row("ppp0", "ppp", "pppoe-client:isp", ""),
		row("wg9", "wireguard", "addon:vpn", ""),
	}, nil
}

// A-5053, owner report: a write at /interface was refused as an unknown command, with nothing to say where the
// interface's settings are. It now names the command that makes the write at the interface's type, and that command,
// run as given, works: the control that the hint is a way through, not a guess. The expected commands are written here
// from the rule (a row's type and key; a port with no row, its type's add; a client's link, the client), not read
// from the code.
func TestInterfaceWriteNamesTheTypeCommand(t *testing.T) {
	f := newFixtureWith(t, testbox.With{Objects: []*schema.Object{&iface.Interface, &iface.Ethernet, &iface.VLAN, &iface.Loopback, &iface.WireGuard, &pppoeStandIn}, Subsystems: []recon.Subsystem{ifaceView{}}})
	s := f.session()
	s.ok("/interface ethernet add default-name=eth2 name=wan")
	s.ok("/interface vlan add name=vlan12 vlan-id=12 parent=wan")
	run := regexp.MustCompile(`Run: (.+)$`)
	for _, c := range []struct{ line, want string }{
		{"/interface set vlan12 mtu=1400", "/interface/vlan set vlan12 mtu=1400"},
		{"/interface edit vlan12 mtu=1400", "/interface/vlan set vlan12 mtu=1400"},
		{"/interface disable vlan12", "/interface/vlan disable vlan12"},
		// A renamed port: its row's key is the name it was first seen with.
		{"/interface set wan mtu=1450", "/interface/ethernet set eth2 mtu=1450"},
		// A port with no row: its type's add, filled in.
		{"/interface set eth0 mtu=1400", "/interface/ethernet add default-name=eth0 mtu=1400"},
		{"/interface disable eth0", "/interface/ethernet add default-name=eth0 disabled=yes"},
		{"/interface set ppp0 mtu=1480", "/interface/pppoe-client set isp mtu=1480"},
	} {
		code, msg := s.code(c.line)
		if code != ExitUsage {
			t.Errorf("%s: exit %d %q, want a usage refusal", c.line, code, msg)
		}
		m := run.FindStringSubmatch(msg)
		if m == nil || m[1] != c.want {
			t.Errorf("%s: %q, want it to name %q", c.line, msg, c.want)
		}
		if strings.Contains(msg, "no command or menu") {
			t.Errorf("%s: still the unknown command's refusal: %q", c.line, msg)
		}
	}
	// Nothing to edit: the reason, and no command.
	for line, want := range map[string]string{
		"/interface set lo mtu=9000":       "kernel's own loopback",
		"/interface set veth-web mtu=1400": "container web",
		"/interface set wg9 mtu=1400":      "made by addon:vpn",
		"/interface set eth0":              "Run: /interface/ethernet add default-name=eth0",
		"/interface set":                   "holds no settings",
		"/interface set nosuch mtu=1":      "no interface nosuch",
		"/interface unset eth0 mtu":        "nothing to unset",
	} {
		code, msg := s.code(line)
		if code != ExitUsage || !strings.Contains(msg, want) {
			t.Errorf("%s: exit %d %q, want a refusal saying %q", line, code, msg, want)
		}
		if strings.HasPrefix(want, "Run:") {
			continue
		}
		if strings.Contains(msg, "Run:") {
			t.Errorf("%s: names a command for an interface with nothing to edit: %q", line, msg)
		}
	}
	// Control: the commands named are real ones that work.
	s.ok("/interface/vlan set vlan12 mtu=1400")
	s.ok("/interface/ethernet add default-name=eth0 mtu=1400")
	if out := s.ok("/interface/ethernet get eth0 mtu"); strings.TrimSpace(out) != "1400" {
		t.Errorf("the named add did not make eth0's row with its MTU: %q", out)
	}
	if out := s.ok("/interface/vlan get vlan12 mtu"); strings.TrimSpace(out) != "1400" {
		t.Errorf("the named set did not change vlan12: %q", out)
	}
	// A-5482: the view still calls eth0 the kernel's (a box whose row is not on record, as
	// a fresh install's nameless row was), but the row is there now: the hint is a set of that row, which works,
	// never the add, which E-UNIQUE refuses. The control is the add named above, before the row existed.
	for line, want := range map[string]string{
		"/interface set eth0 mtu=1450": "/interface/ethernet set eth0 mtu=1450",
		"/interface disable eth0":      "/interface/ethernet disable eth0",
	} {
		_, msg := s.code(line)
		if m := run.FindStringSubmatch(msg); m == nil || m[1] != want {
			t.Errorf("%s with eth0's row there: %q, want it to name %q", line, msg, want)
		}
	}
	s.ok("/interface/ethernet set eth0 mtu=1450")
	if out := s.ok("/interface/ethernet get eth0 mtu"); strings.TrimSpace(out) != "1450" {
		t.Errorf("the named set did not change eth0's row: %q", out)
	}
	// Control: an unknown word at /interface is still the unknown command's refusal, and print still reads the view.
	if _, msg := s.code("/interface frobnicate eth0"); !strings.Contains(msg, "no command or menu") {
		t.Errorf("an unknown word: %q", msg)
	}
	if out := s.ok("/interface print"); !strings.Contains(out, "vlan12") {
		t.Errorf("print at /interface: %q", out)
	}
}
