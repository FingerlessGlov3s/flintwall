package lldp

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/services"
)

type row struct {
	path, id string
	f        map[string]any
}

func effective(t *testing.T, rows ...row) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		id := r.id
		if id == "" {
			id = "01J00000000000000000000" + string(rune('A'+i)) + "00"
		}
		rw := schema.NewRow(id, "")
		if o.Kind == schema.Singleton {
			rw = schema.NewRow(schema.SingletonID, "")
		}
		for k, v := range r.f {
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(r.path, rw)
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

type m = map[string]any

func sub(ports ...string) *Subsystem {
	return New(SubOptions{
		Engine:  Options{Open: func(n string) (Conn, error) { return newFake(n, 1), nil }, Chassis: func() (net.HardwareAddr, error) { return chassis, nil }, FastStart: time.Hour},
		Version: "1.2.3", Ports: func() []string { return ports },
		Exists: func(n string) bool { return n != "gone0" },
	})
}

func desired(t *testing.T, s *Subsystem, e *schema.Effective) map[string]PortConfig {
	t.Helper()
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	return d.(map[string]PortConfig)
}

func TestDesiredPorts(t *testing.T) {
	s := sub("eth0", "eth1")
	e := effective(t,
		row{"/system/identity", "", m{"name": "fw-one"}},
		row{"/interface/ethernet", "", m{"default-name": "eth2", "name": "wan0"}},
		row{"/interface/ethernet", "", m{"default-name": "gone0"}},
		row{"/firewall/zone", "", m{"name": "WAN", "role": "wan", "interfaces": []string{"wan0"}}},
		row{"/interface/bridge", "", m{"name": "br0"}},
		row{"/interface/bridge/port", "", m{"interface": "eth1", "bridge": "br0"}},
		row{"/ip/address", "", m{"address": "192.0.2.1/24", "interface": "eth0"}},
		row{"/ipv6/address", "", m{"address": "2001:db8::1/64", "interface": "eth0"}},
		row{"/ipv6/address", "", m{"address": "fe80::1/64", "interface": "eth0"}},
		row{"/system/lldp", "", m{"interface": "eth0", "tx-interval": 60, "tx-hold": 3, "port-id-subtype": "mac", "port-description": "uplink",
			"advertise-mgmt-address": []string{"eth0", "192.0.2.1"}, "system-description": "custom"}})
	d := desired(t, s, e)
	if len(d) != 3 {
		t.Fatalf("%v", d)
	}
	// The port with a row.
	c := d["eth0"]
	if c.Interval != 60 || c.Hold != 3 || c.PortIDSubtype != "mac" || c.PortDesc != "uplink" || c.SysDesc != "custom" || c.SysName != "fw-one" || c.Mode != "tx-and-rx" || c.Why != "default-mode" {
		t.Errorf("eth0: %+v", c)
	}
	// Its addresses: the interface's global ones and the listed one, once each, no link-local.
	if len(c.Mgmt) != 2 || c.Mgmt[0] != netip.MustParseAddr("192.0.2.1") || c.Mgmt[1] != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("mgmt %v", c.Mgmt)
	}
	// A bridge port, with the defaults.
	c = d["eth1"]
	if !c.Bridge || c.Interval != 30 || c.Hold != 4 || c.SysDesc != "Flintwall 1.2.3" || len(c.Mgmt) != 0 || c.PortIDSubtype != "interface-name" {
		t.Errorf("eth1: %+v", c)
	}
	// A renamed port, in a wan zone: off, and the reason is the roles.
	if c = d["wan0"]; c.Mode != "no" || !strings.Contains(c.Why, "zone roles") {
		t.Errorf("wan0: %+v", c)
	}
	// A port that is not there is left out, not failed.
	if _, ok := d["gone0"]; ok {
		t.Error("a missing port is in the plan")
	}
	// A rename of the box and an explicit name: the identity is followed unless set.
	e2 := effective(t, row{"/system/identity", "", m{"name": "fw-two"}}, row{"/system/lldp/settings", "", m{"system-name": "fixed"}})
	if got := desired(t, sub("eth0"), e2)["eth0"].SysName; got != "fixed" {
		t.Errorf("settings name: %s", got)
	}
	e3 := effective(t, row{"/system/identity", "", m{"name": "fw-two"}})
	if got := desired(t, sub("eth0"), e3)["eth0"].SysName; got != "fw-two" {
		t.Errorf("identity name after a rename: %s", got)
	}
}

func TestBondRowReachesMembers(t *testing.T) {
	s := sub()
	e := effective(t,
		row{"/interface/ethernet", "", m{"default-name": "eth0"}}, row{"/interface/ethernet", "", m{"default-name": "eth1"}},
		row{"/interface/bond", "", m{"name": "bond0", "mode": "802.3ad", "slaves": []string{"eth0", "eth1"}}},
		row{"/system/lldp", "", m{"interface": "bond0", "mode": "rx-only", "tx-interval": 10}})
	d := desired(t, s, e)
	for _, p := range []string{"eth0", "eth1"} {
		if d[p].Mode != "rx-only" || d[p].Interval != 10 || d[p].Why != "row" {
			t.Errorf("%s: %+v", p, d[p])
		}
	}
	if _, ok := d["bond0"]; ok {
		t.Error("the bond itself is a port")
	}
}

func TestPlanApplyVerify(t *testing.T) {
	s := sub("eth0", "eth1")
	defer s.Close()
	e := effective(t, row{"/firewall/zone", "", m{"name": "WAN", "role": "wan", "interfaces": []string{"eth1"}}})
	want, _ := s.Desired(e)
	act, _ := s.Actual(context.Background())
	ops := s.Plan(want, act)
	if len(ops) != 1 {
		t.Fatalf("first plan: %v", ops)
	}
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	if got := s.Engine().Running(); len(got) != 1 || got["eth0"].Mode != "tx-and-rx" {
		t.Errorf("running %v (the wan port stays off)", got)
	}
	// Nothing changed: no plan, no drift.
	act, _ = s.Actual(context.Background())
	if ops := s.Plan(want, act); len(ops) != 0 {
		t.Errorf("a second plan: %v", ops)
	}
	if d := s.Verify(context.Background(), want); len(d) != 0 {
		t.Errorf("drift: %v", d)
	}
	// A change in a field plans an update, and a socket that cannot open is drift, retried by the next pass.
	e2 := effective(t, row{"/system/lldp", "", m{"interface": "eth0", "tx-interval": 99}}, row{"/firewall/zone", "", m{"name": "WAN", "role": "wan", "interfaces": []string{"eth1"}}})
	want2, _ := s.Desired(e2)
	if ops := s.Plan(want2, act); len(ops) != 1 {
		t.Errorf("a changed interval: %v", ops)
	}
	s2 := New(SubOptions{Engine: Options{Open: func(string) (Conn, error) { return nil, net.ErrClosed }, Chassis: func() (net.HardwareAddr, error) { return chassis, nil }},
		Ports: func() []string { return []string{"eth0"} }, Exists: func(string) bool { return true }})
	w3, _ := s2.Desired(effective(t))
	s2.Apply(context.Background(), s2.Plan(w3, nil))
	d := s2.Verify(context.Background(), w3)
	if len(d) != 1 || d[0].Field != "socket" || !strings.Contains(d[0].Got, "closed") {
		t.Errorf("drift for a socket that will not open: %v", d)
	}
	var _ recon.ViewSource = s
}

func TestViews(t *testing.T) {
	s := sub("eth0", "eth1")
	defer s.Close()
	e := effective(t, row{"/firewall/zone", "", m{"name": "WAN", "role": "wan", "interfaces": []string{"eth1"}}})
	want, _ := s.Desired(e)
	s.Apply(context.Background(), s.Plan(want, nil))
	// A neighbour whose names carry an escape sequence and a bidirectional override.
	f := Frame{Chassis: ID{SubChassisMAC, []byte{2, 0, 0, 0, 0, 9}}, Port: ID{SubPortIfName, []byte("ge\x1b[31m1")}, TTL: 120, SysName: []byte("evil\x1b]0;x\x07\u202e"),
		HasCaps: true, Caps: 0x14, Enabled: 0x10, Mgmt: []netip.Addr{netip.MustParseAddr("198.51.100.1")}, HasPVID: true, PVID: 5, MaxFrame: 1518, Unknown: 2}
	s.Engine().Table.Add("eth0", net.HardwareAddr{2, 0, 0, 0, 0, 1}, f, time.Now())
	rows, err := s.View(context.Background(), services.LLDPNeighborPath, nil)
	if err != nil || len(rows) != 1 {
		t.Fatal(err, rows)
	}
	r := rows[0]
	for k, v := range r {
		if str, ok := v.(string); ok && strings.ContainsAny(str, "\x1b\x07\u202e") {
			t.Errorf("%s is not escaped: %q", k, str)
		}
	}
	if r["interface"] != "eth0" || r["ttl"] != 120 || r["port-vlan-id"] != 5 || r["max-frame-size"] != 1518 || r["unknown-tlvs"] != 2 {
		t.Errorf("%v", r)
	}
	if caps := r["capabilities"].([]string); len(caps) != 2 || caps[0] != "bridge" || caps[1] != "router" {
		t.Errorf("caps %v", caps)
	}
	if rows, _ = s.View(context.Background(), services.LLDPNeighborPath, map[string]string{"interface": "eth1"}); len(rows) != 0 {
		t.Error("the interface filter let a neighbour of another port through")
	}
	// The ports view lists the running port, and the one that is off with its reason.
	rows, _ = s.View(context.Background(), services.LLDPPortPath, nil)
	by := map[string]map[string]any{}
	for _, p := range rows {
		by[p["interface"].(string)] = p
	}
	if by["eth0"]["state"] != "running" || by["eth0"]["why"] != "default-mode" || by["eth1"]["state"] != "off" || !strings.Contains(by["eth1"]["why"].(string), "all wan") {
		t.Errorf("%v", by)
	}
	if _, err := s.View(context.Background(), "/nope", nil); err == nil {
		t.Error("an unknown view answered")
	}
}

// Plan stores the last config as a request's View reads it. Run under the race detector
// (go test -race) a plain map write there is reported; here the visible result is that View answers
// the stored config's rows, every time, while Plan replaces it.
func TestPlanAndViewShareTheLastConfigSafely(t *testing.T) {
	s := sub("eth0")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			s.Plan(map[string]PortConfig{"eth0": {Mode: "tx-and-rx"}}, nil)
		}
	}()
	s.Plan(map[string]PortConfig{"eth0": {Mode: "tx-and-rx"}}, nil)
	for i := 0; i < 200; i++ {
		rows, err := s.View(context.Background(), services.LLDPPortPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0]["interface"] != "eth0" {
			t.Fatalf("View = %v", rows)
		}
	}
	close(stop)
	wg.Wait()
}
