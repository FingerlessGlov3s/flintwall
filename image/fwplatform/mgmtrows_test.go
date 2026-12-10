package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// T-MGMT-2 (A-5131): the first config's rows for the management port. What each family should give is
// written here from the decision, not read from MgmtRows: a static address gives an /ip/address row and,
// with a gateway, a default route; DHCP, SLAAC and none give nothing and leave management-from at boot.
func TestMgmtRowsAreTheBootsRecord(t *testing.T) {
	rows, err := MgmtRows("eth1", "192.0.2.10/24", "192.0.2.1", "2001:db8::10/64", "fe80::1")
	if err != nil {
		t.Fatal(err)
	}
	type want struct{ path, field, value string }
	got := map[string]bool{}
	for _, r := range rows {
		for k, v := range r.Fields {
			b, _ := json.Marshal(v)
			got[r.Path+" "+k+"="+string(b)] = true
		}
	}
	for _, w := range []want{
		{"/ip/address", "address", `"192.0.2.10/24"`},
		{"/ipv6/address", "address", `"2001:db8::10/64"`},
		{"/ip/address", "interface", `"eth1"`},
		{"/ipv6/address", "interface", `"eth1"`},
		{"/ipv6/address", "no-dad", `true`}, // as net-apply's nodad
		{"/ip/route", "dst-address", `"0.0.0.0/0"`},
		{"/ipv6/route", "dst-address", `"::/0"`},
		{"/ip/route", "gateway", `["192.0.2.1"]`},
		{"/ipv6/route", "gateway", `["fe80::1%eth1"]`}, // link-local, with its interface
		{"/ip/settings", "management-from", `"config"`},
		{"/interface/ethernet", "default-name", `"eth1"`}, // the port's own row, so the addresses' interface is defined (A-5190)
		{"/interface/ethernet", "name", `"eth1"`},         // named as it is, a complete row (A-5482)
	} {
		if !got[w.path+" "+w.field+"="+w.value] {
			t.Errorf("no %s with %s=%s in %v", w.path, w.field, w.value, got)
		}
	}
	// The IPv4 row has no no-dad (IPv6 only) and no broadcast of its own (auto, as net-apply's broadcast +).
	for _, r := range rows {
		if r.Path == "/ip/address" && r.Fields["address"] == "192.0.2.10/24" {
			if _, has := r.Fields["no-dad"]; has {
				t.Errorf("the IPv4 address has no-dad: %v", r.Fields)
			}
			if _, has := r.Fields["broadcast"]; has {
				t.Errorf("the IPv4 address sets broadcast, which should stay auto: %v", r.Fields)
			}
		}
	}

	// One ethernet row for two families, and it sets nothing but the port it names.
	if n := countPath(rows, "/interface/ethernet"); n != 1 {
		t.Errorf("%d ethernet rows, want one", n)
	}
	for _, r := range rows {
		if r.Path == "/interface/ethernet" && (len(r.Fields) != 2 || r.Fields["name"] != r.Fields["default-name"]) {
			t.Errorf("the ethernet row sets more than its names, or renames the port: %v", r.Fields)
		}
	}

	// No gateway: the address alone.
	rows, _ = MgmtRows("eth1", "192.0.2.10/24", "", "none", "")
	if n := countPath(rows, "/ip/route") + countPath(rows, "/ipv6/route"); n != 0 || countPath(rows, "/ip/address") != 1 {
		t.Errorf("an address with no gateway: %d routes, %d addresses", n, countPath(rows, "/ip/address"))
	}

	// What stays the boot's: DHCP, SLAAC, none, and no port. The control is the static case above.
	for _, c := range [][5]string{
		{"eth1", "dhcp", "", "dhcp", ""},
		{"eth1", "none", "", "auto", ""},
		{"eth1", "none", "", "none", ""},
		{"none", "192.0.2.10/24", "192.0.2.1", "none", ""},
	} {
		rows, err := MgmtRows(c[0], c[1], c[2], c[3], c[4])
		if err != nil || rows != nil {
			t.Errorf("%v: rows %v, error %v; want none", c, rows, err)
		}
	}

	// A gateway of the other family is refused, not dropped; the right family is the control.
	if _, err := MgmtRows("eth1", "192.0.2.10/24", "2001:db8::1", "none", ""); err == nil {
		t.Error("an IPv6 gateway for IPv4 was taken")
	}
	if _, err := MgmtRows("eth1", "192.0.2.10/24", "192.0.2.1", "none", ""); err != nil {
		t.Errorf("control: %v", err)
	}
}

func countPath(rows []*firstRow, path string) int {
	n := 0
	for _, r := range rows {
		if r.Path == path {
			n++
		}
	}
	return n
}

// T-MGMT-2: the rows go through the real schema and the engine's first-config path on both families, and
// the running config is what they say: management-from=config, the address on the port, the defaults. One
// /ip/settings row, with forwarding off as before.
func TestFirstConfigWithMgmtRowsIsCommitted(t *testing.T) {
	mgmt, err := MgmtRows("eth1", "192.0.2.10/24", "192.0.2.1", "2001:db8::10/64", "2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := FirstConfigWith("eth1", "fw", "2001:db8::10/64", nil, nil, mgmt...)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(cfg), `"path": "/ip/settings"`); n != 1 {
		t.Fatalf("%d /ip/settings rows, want one:\n%s", n, cfg)
	}
	e := realEngine(t)
	if _, err := e.FirstConfig(context.Background(), from(string(cfg))); err != nil {
		t.Fatalf("refused: %v\n%s", err, cfg)
	}
	_, run := e.Running()
	s, _ := run.Row("/ip/settings", "")
	for _, r := range run.Rows("/ip/settings") {
		s = r
	}
	if s.Get("management-from").Str() != "config" || s.Get("ipv4-forward").Bool() {
		t.Errorf("/ip/settings: management-from=%q forward=%v", s.Get("management-from").Str(), s.Get("forward").Bool())
	}
	// A fresh install must commit cleanly: no W-ADDR-IFACE for the installer's own address rows (A-5190).
	// The control is the same config without the ethernet row, which does warn, on both families.
	warns := func(cfg *schema.Config) int {
		n := 0
		for _, p := range schema.ValidateRows(e.Registry(), cfg) {
			if p.Code == "W-ADDR-IFACE" {
				n++
			}
		}
		return n
	}
	if n := warns(run); n != 0 {
		t.Errorf("%d W-ADDR-IFACE warnings on the fresh install's own config", n)
	}
	// Control: the same rows without the ethernet row warn once per address, so the check can fail.
	var without []*firstRow
	for _, r := range mgmt {
		if r.Path != "/interface/ethernet" {
			without = append(without, r)
		}
	}
	cfg2, err := FirstConfigWith("eth1", "fw", "2001:db8::10/64", nil, nil, without...)
	if err != nil {
		t.Fatal(err)
	}
	e2 := realEngine(t)
	if _, err := e2.FirstConfig(context.Background(), from(string(cfg2))); err != nil {
		t.Fatalf("control refused: %v", err)
	}
	_, run2 := e2.Running()
	if n := warns(run2); n != 2 {
		t.Errorf("control: %d W-ADDR-IFACE warnings without the ethernet row, want 2 (IPv4 and IPv6)", n)
	}
	// The management port carries a default route on both families, so it looks like a WAN, and the zone's role says
	// what it is: a fresh install's dry runs list no W-FW-62 (A-863). The control is the same config with the role
	// taken off, which warns, so the check can fail.
	w62 := func(cfg *schema.Config) int {
		n := 0
		for _, p := range schema.ValidateConfig(e.Registry(), cfg, cfg, "") {
			if p.Code == "W-FW-62" {
				n++
			}
		}
		return n
	}
	if n := w62(run); n != 0 {
		t.Errorf("%d W-FW-62 warnings on the fresh install's own config", n)
	}
	for _, z := range run.Rows("/firewall/zone") {
		if z.Get("role").Str() != "management" {
			t.Errorf("zone %s has role %q", z.Get("name").Str(), z.Get("role").Str())
		}
	}
	e3 := realEngine(t)
	noRole := strings.Replace(string(cfg), `"name": "management",
				"role": "management"`, `"name": "management"`, 1)
	if noRole == string(cfg) {
		t.Fatal("the first config has no role to take off")
	}
	if _, err := e3.FirstConfig(context.Background(), from(noRole)); err != nil {
		t.Fatalf("control refused: %v", err)
	}
	_, run3 := e3.Running()
	if n := w62(run3); n != 1 {
		t.Errorf("control: %d W-FW-62 warnings without the role, want 1", n)
	}
	addrs := map[string]string{}
	for _, r := range ipfam.Addresses(run) {
		addrs[r.Get("address").Str()] = r.Get("interface").Str()
	}
	if addrs["192.0.2.10/24"] != "eth1" || addrs["2001:db8::10/64"] != "eth1" {
		t.Errorf("addresses: %v", addrs)
	}
	dsts := map[string]bool{}
	for _, r := range ipfam.Routes(run) {
		dsts[r.Get("dst-address").Str()] = true
	}
	if !dsts["0.0.0.0/0"] || !dsts["::/0"] {
		t.Errorf("defaults: %v", dsts)
	}
}
