package bird

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// ospfRig is a box with one OSPF instance (rows 0), an area (1) and two interface rows (2: lan*, not lan9; 3: wan0),
// and a BGP instance (4) used by one peer (5) and one that nothing uses (6).
func ospfRig(t *testing.T) (*rig, *schema.Effective, string) {
	t.Helper()
	rows := []row{
		{routing.OSPFInstancePath, m("name", "site", "version", "2")},
		{routing.OSPFAreaPath, m("name", "back", "instance", rid(0), "area-id", "0")},
		{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"-lan9", "lan*"})},
		{routing.OSPFInterfacePath, m("area", rid(1), "interfaces", []any{"wan0"})},
		{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
		{routing.BGPPeerPath, m("name", "isp", "instance", rid(4), "remote-address", "192.0.2.2", "remote-as", 64500)},
		{routing.BGPInstancePath, m("name", "idle", "as", 64513)},
	}
	r := newRig(t)
	e := effective(t, rows...)
	r.commit(t, e)
	if r.p.PID() == 0 {
		t.Fatal("BIRD was not started: the control has nothing to read")
	}
	return r, e, conf.Name("ospf", rid(0))
}

func (r *rig) row(t *testing.T, e *schema.Effective, path, id string) *schema.EffRow {
	t.Helper()
	er, ok := e.Row(path, id)
	if !ok {
		t.Fatalf("no row %s %s", path, id)
	}
	return &er
}

const neighborsReply = "1002-ospf_%s:\n1002-Router ID      Pri          State      DTime   Interface  Router IP\n1002-192.0.2.2         1     Full/BDR     00:33   lan0       192.0.2.2\n1002-192.0.2.3         1     Full/DR      00:31   wan0       192.0.2.3\n1002-192.0.2.4         1     Full/DR      00:31   lan9       192.0.2.4\n0000 \n"

func TestOSPFAreaShowLSDBNamesItsInstanceAndArea(t *testing.T) {
	r, e, proto := ospfRig(t)
	r.c.cmds = nil
	if _, err := r.s.Action(context.Background(), routing.OSPFAreaPath, "show-lsdb", r.row(t, e, routing.OSPFAreaPath, rid(1)), rid(1), nil); err != nil {
		t.Fatal(err)
	}
	want := `show ospf lsadb area 0 ` + proto
	if len(r.c.cmds) != 1 || r.c.cmds[0] != want {
		t.Errorf("commands %q, want %q", r.c.cmds, want)
	}
	// The control: a row that is not an area is refused, not answered from the whole database.
	_, err := r.s.Action(context.Background(), routing.OSPFAreaPath, "show-lsdb", nil, "nope", nil)
	var ae *recon.ArgError
	if !errors.As(err, &ae) || ae.Code != "E-BIRD-2" {
		t.Errorf("an area that is not there: %v", err)
	}
}

func TestOSPFInstanceShowLSDBHonoursItsArguments(t *testing.T) {
	r, e, proto := ospfRig(t)
	r.c.cmds = nil
	args := map[string]any{"area": "0.0.0.1", "type": "1", "router": "192.0.2.9"}
	if _, err := r.s.Action(context.Background(), routing.OSPFInstancePath, "show-lsdb", r.row(t, e, routing.OSPFInstancePath, rid(0)), rid(0), args); err != nil {
		t.Fatal(err)
	}
	want := `show ospf lsadb area 0.0.0.1 type 1 router 192.0.2.9 ` + proto
	if len(r.c.cmds) != 1 || r.c.cmds[0] != want {
		t.Errorf("commands %q, want %q", r.c.cmds, want)
	}
	for name, bad := range map[string]map[string]any{
		"area":   {"area": "0 area 1"},
		"type":   {"type": "x"},
		"router": {"router": "2001:db8::1"},
	} {
		_, err := r.s.Action(context.Background(), routing.OSPFInstancePath, "show-lsdb", r.row(t, e, routing.OSPFInstancePath, rid(0)), rid(0), bad)
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := r.s.Action(context.Background(), routing.OSPFInstancePath, "show-lsdb", r.row(t, e, routing.OSPFInstancePath, rid(0)), rid(0), map[string]any{"self": true, "router": "192.0.2.9"})
	if err == nil {
		t.Error("self with a router was taken")
	}
}

func TestOSPFInterfaceShowNeighborsKeepsWhatTheRowTakes(t *testing.T) {
	r, e, proto := ospfRig(t)
	r.c.answers["show ospf neighbors"] = strings.ReplaceAll(neighborsReply, "%s", strings.TrimPrefix(proto, "ospf_"))
	got := func(id string) []string {
		out, err := r.s.Action(context.Background(), routing.OSPFInterfacePath, "show-neighbors", r.row(t, e, routing.OSPFInterfacePath, id), id, nil)
		if err != nil {
			t.Fatal(err)
		}
		var ifs []string
		for _, n := range out["neighbors"].([]map[string]any) {
			ifs = append(ifs, n["interface"].(string))
		}
		return ifs
	}
	// lan* takes lan0 and, by the leading -, leaves lan9 out; the other row takes wan0 only.
	if g := got(rid(2)); len(g) != 1 || g[0] != "lan0" {
		t.Errorf("lan* with -lan9: %v", g)
	}
	if g := got(rid(3)); len(g) != 1 || g[0] != "wan0" {
		t.Errorf("wan0: %v", g)
	}
}

func TestOSPFNeighborShowLSDBAsksForItsRouter(t *testing.T) {
	r, e, proto := ospfRig(t)
	r.c.answers["show ospf neighbors"] = strings.ReplaceAll(neighborsReply, "%s", strings.TrimPrefix(proto, "ospf_"))
	_ = e
	r.c.cmds = nil
	if _, err := r.s.Action(context.Background(), routing.OSPFNeighborPath, "show-lsdb", nil, "192.0.2.3", nil); err != nil {
		t.Fatal(err)
	}
	want := `show ospf lsadb router 192.0.2.3 ` + proto
	if n := len(r.c.cmds); n != 2 || r.c.cmds[1] != want {
		t.Errorf("commands %q, want the second to be %q", r.c.cmds, want)
	}
	if _, err := r.s.Action(context.Background(), routing.OSPFNeighborPath, "show-lsdb", nil, "192.0.2.99", nil); err == nil {
		t.Error("a neighbour that is not there was answered")
	}
}

const bfdReply = "1020-Name       Proto      Table      State  Since         Info\n1020-bfd_main   BFD        ---        up     2026-11-28    \n1020-\n1020-Session 1\n1020-  Address: 192.0.2.2\n1020-  Interface: lan0\n1020-  Session type: Direct\n1020-  Session state: Up\n1020-\n1020-Session 2\n1020-  Address: 2001:db8::2\n1020-  Interface: ---\n1020-  Session type: Multihop\n1020-  Session state: Up\n0000 \n"

func TestBFDShowSessionsFiltersByFamilyAndKind(t *testing.T) {
	r, _, _ := ospfRig(t)
	r.c.answers["show bfd sessions all"] = bfdReply
	count := func(args map[string]any) int {
		t.Helper()
		out, err := r.s.Action(context.Background(), routing.BFDSessionPath, "show-sessions", nil, "", args)
		if err != nil {
			t.Fatal(err)
		}
		return len(out["sessions"].([]map[string]any))
	}
	if n := count(nil); n != 2 {
		t.Fatalf("with no filter: %d sessions, want 2 (the control for the filters below)", n)
	}
	for name, c := range map[string]struct {
		args map[string]any
		want int
	}{
		"ipv4":      {map[string]any{"family": "ipv4"}, 1},
		"ipv6":      {map[string]any{"family": "ipv6"}, 1},
		"multihop":  {map[string]any{"type": "multihop"}, 1},
		"direct":    {map[string]any{"type": "direct"}, 1},
		"address":   {map[string]any{"address": "2001:db8::2"}, 1},
		"interface": {map[string]any{"interface": "lan0"}, 1},
		"none":      {map[string]any{"address": "198.51.100.1"}, 0},
	} {
		if n := count(c.args); n != c.want {
			t.Errorf("%s: %d sessions, want %d", name, n, c.want)
		}
	}
	_, err := r.s.Action(context.Background(), routing.BFDSessionPath, "show-sessions", nil, "", map[string]any{"address": "nope"})
	var ae *recon.ArgError
	if !errors.As(err, &ae) || ae.Arg != "address" {
		t.Errorf("a bad address: %v", err)
	}
}

func TestBGPInstanceShowConfigIsItsPeers(t *testing.T) {
	r, e, _ := ospfRig(t)
	out, err := r.s.Action(context.Background(), routing.BGPInstancePath, "show-config", r.row(t, e, routing.BGPInstancePath, rid(4)), rid(4), nil)
	if err != nil {
		t.Fatal(err)
	}
	if txt, _ := out["config"].(string); !strings.Contains(txt, "protocol bgp") {
		t.Errorf("an instance with a peer answers %q, want its peer's protocol", out["config"])
	}
	// The control: an instance nothing uses is not answered with an empty text as if it were fine.
	_, err = r.s.Action(context.Background(), routing.BGPInstancePath, "show-config", r.row(t, e, routing.BGPInstancePath, rid(6)), rid(6), nil)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-BIRD-5" {
		t.Errorf("an instance no peer uses: %v", err)
	}
}

func TestShowActionsAreRoutedToTheSubsystem(t *testing.T) {
	r, _, _ := ospfRig(t)
	got := map[string]bool{}
	for _, p := range r.s.ActionPaths() {
		got[p] = true
	}
	for _, p := range []string{routing.OSPFAreaPath, routing.OSPFInterfacePath, routing.OSPFNeighborPath, routing.BFDSessionPath} {
		if !got[p] {
			t.Errorf("%s has show actions and the subsystem does not take it", p)
		}
	}
}

// The OSPF show commands take the protocol as a bare symbol: a quoted name is a syntax error in the daemon (found in
// the lab, where BIRD answered "syntax error, unexpected TEXT"). The instance's state and topology are the same.
func TestOSPFShowCommandsWriteTheProtocolBare(t *testing.T) {
	r, e, proto := ospfRig(t)
	for _, name := range []string{"show-state", "show-topology"} {
		r.c.cmds = nil
		if _, err := r.s.Action(context.Background(), routing.OSPFInstancePath, name, r.row(t, e, routing.OSPFInstancePath, rid(0)), rid(0), nil); err != nil {
			t.Fatal(err)
		}
		want := "show ospf " + strings.TrimPrefix(name, "show-") + " " + proto
		if len(r.c.cmds) != 1 || r.c.cmds[0] != want {
			t.Errorf("%s: commands %q, want %q", name, r.c.cmds, want)
		}
	}
	// A name the daemon's command could not carry is refused, not sent.
	for _, bad := range []string{"ospf x", `ospf_"x`, "Ospf_x", ""} {
		if _, err := lsadbCommand(bad, "", "", "", false); err == nil {
			t.Errorf("the name %q was written to a command", bad)
		}
	}
	if _, err := lsadbCommand("ospf_a1", "", "", "", false); err != nil {
		t.Errorf("control: %v", err)
	}
}
