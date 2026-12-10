package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/system"
)

func bootEffective(t *testing.T, fields map[string]any, rows ...[2]string) *schema.Effective {
	t.Helper()
	objs := []*schema.Object{&system.Console, &system.Resource, &system.Settings, &iface.Ethernet, &iface.VLAN, &iface.Bridge, &iface.WireGuard, &iface.GRE, &iface.VXLAN}
	reg, err := schema.NewRegistry(objs)
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	if len(fields) > 0 {
		row := schema.NewRow(schema.SingletonID, "")
		for k, v := range fields {
			val, err := reg.Object(system.SettingsPath).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(k, val)
		}
		b.Put(system.SettingsPath, row)
	}
	for _, r := range rows {
		b.Put(r[0], schema.NewRow(r[1], ""))
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

func bootSub(t *testing.T) (*Subsystem, string, string) {
	d := t.TempDir()
	proc := filepath.Join(d, "proc", "sys", "kernel")
	os.MkdirAll(proc, 0o755)
	os.WriteFile(filepath.Join(proc, "modules_disabled"), []byte("1\n"), 0o644)
	allow := filepath.Join(d, "modules.allow")
	os.WriteFile(allow, []byte("# the image's\nnf_tables core\nwireguard\ngre\nip_gre\nip6_gre\nbridge\n8021q\nvxlan\n"), 0o644)
	conf := filepath.Join(d, "config", "bootstrap", "boot.conf")
	return New(Options{BootConf: conf, ModulesAllow: allow, Proc: filepath.Join(d, "proc")}), conf, d
}

// The keys the core owns are rewritten in place, the rest of the file is left, and a missing key is
// added; text that is already right is not written again.
func TestRenderBootConf(t *testing.T) {
	old := "# written by the installer\nPRELOAD_MODULES=in-use\nMODULE_LOCK=yes\nOTHER=kept\n"
	got := renderBootConf(old, "no", "all")
	if got != "# written by the installer\nPRELOAD_MODULES=all\nMODULE_LOCK=no\nOTHER=kept\n" {
		t.Errorf("%q", got)
	}
	if got := renderBootConf("OTHER=1\n", "yes", "in-use"); got != "OTHER=1\nMODULE_LOCK=yes\nPRELOAD_MODULES=in-use\n" {
		t.Errorf("a missing key: %q", got)
	}
	if got := renderBootConf("", "yes", "in-use"); got != "MODULE_LOCK=yes\nPRELOAD_MODULES=in-use\n" {
		t.Errorf("no file: %q", got)
	}
	if got := renderBootConf("MODULE_LOCK=yes\nMODULE_LOCK=no\n", "yes", "in-use"); strings.Count(got, "MODULE_LOCK") != 1 {
		t.Errorf("a key twice: %q", got)
	}
	l, p := parseBootConf(got)
	if l != "no" || p != "all" {
		t.Errorf("%q %q", l, p)
	}
}

func TestModuleLockAndPreloadWriteTheBootFile(t *testing.T) {
	s, conf, _ := bootSub(t)
	os.MkdirAll(filepath.Dir(conf), 0o755)
	os.WriteFile(conf, []byte("PRELOAD_MODULES=in-use\nMODULE_LOCK=yes\n"), 0o644)
	// The defaults change nothing: no op, and the file is not touched.
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	os.Chtimes(conf, old, old)
	if ops, err := pass(t, s, bootEffective(t, nil)); err != nil || len(ops) != 0 {
		t.Fatalf("defaults: %v %v", ops, err)
	}
	if st2, _ := os.Stat(conf); !st2.ModTime().Equal(old) {
		t.Error("the file was rewritten with nothing changed")
	}
	// module-lock=no and preload-modules=all.
	ops, err := pass(t, s, bootEffective(t, map[string]any{"module-lock": false, "preload-modules": "all"}))
	if err != nil || len(ops) != 1 || ops[0].Object != "boot-file" {
		t.Fatalf("%v %v", ops, err)
	}
	if b, _ := os.ReadFile(conf); string(b) != "PRELOAD_MODULES=all\nMODULE_LOCK=no\n" {
		t.Fatalf("%q", b)
	}
	// Running the same pass again plans nothing.
	if ops, err := pass(t, s, bootEffective(t, map[string]any{"module-lock": false, "preload-modules": "all"})); err != nil || len(ops) != 0 {
		t.Fatalf("a second pass: %v %v", ops, err)
	}
	// module-lock alone, with preload-modules left where it is.
	if _, err := pass(t, s, bootEffective(t, map[string]any{"module-lock": false, "preload-modules": "all"})); err != nil {
		t.Fatal(err)
	}
	if _, err := pass(t, s, bootEffective(t, map[string]any{"module-lock": true, "preload-modules": "all"})); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(conf); string(b) != "PRELOAD_MODULES=all\nMODULE_LOCK=yes\n" {
		t.Fatalf("module-lock alone: %q", b)
	}
	// And back.
	if _, err := pass(t, s, bootEffective(t, nil)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(conf); string(b) != "PRELOAD_MODULES=in-use\nMODULE_LOCK=yes\n" {
		t.Fatalf("%q", b)
	}
	// A file that drifted is found, and the plan puts it right.
	os.WriteFile(conf, []byte("PRELOAD_MODULES=all\nMODULE_LOCK=yes\n"), 0o644)
	d, _ := s.Desired(bootEffective(t, nil))
	if dr := s.Verify(context.Background(), d); len(dr) != 1 || dr[0].Field != "preload-modules" || dr[0].Got != "all" {
		t.Fatalf("drift %+v", dr)
	}
	if ops, err := pass(t, s, bootEffective(t, nil)); err != nil || len(ops) != 1 {
		t.Fatalf("%v %v", ops, err)
	}
}

// With no boot file a change from the defaults is refused, E-SETTINGS-1, and the defaults are not.
func TestBootFileSettingsRefusedWithoutOne(t *testing.T) {
	s := New(Options{})
	if ops, err := pass(t, s, bootEffective(t, nil)); err != nil || len(ops) != 0 {
		t.Fatalf("defaults: %v %v", ops, err)
	}
	for _, f := range []map[string]any{{"module-lock": false}, {"preload-modules": "all"}} {
		_, err := pass(t, s, bootEffective(t, f))
		p, ok := err.(*schema.Problem)
		if !ok || p.Code != "E-SETTINGS-1" {
			t.Errorf("%v: %v", f, err)
		}
	}
}

// preload-modules=in-use is the modules the config needs: a configured kind of interface names its
// driver's modules, only those the image allows, written sorted.
func TestInUseModulesFollowTheConfig(t *testing.T) {
	s, conf, _ := bootSub(t)
	e := bootEffective(t, nil, [2]string{"/interface/wireguard", "wg0"}, [2]string{"/interface/gre", "g0"}, [2]string{"/interface/vlan", "v10"})
	if _, err := pass(t, s, e); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(conf), "modules.in-use"))
	if err != nil {
		t.Fatal(err)
	}
	// ip6_tunnel is not in the test's allow list, so it is not named; the rest are, sorted.
	if string(b) != "8021q\ngre\nip6_gre\nip_gre\nwireguard\n" {
		t.Fatalf("%q", b)
	}
	// Control: no tunnels, no list entries (an empty file, so a removed interface drops its modules).
	if _, err := pass(t, s, bootEffective(t, nil)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(conf), "modules.in-use")); len(b) != 0 {
		t.Fatalf("%q", b)
	}
	// A module not allowed never reaches the list, and a kind with no row adds nothing.
	allow := readAllow(s.o.ModulesAllow)
	if got := modulesFor(bootEffective(t, nil, [2]string{"/interface/vxlan", "x"}), map[string]bool{}); got != "" {
		t.Errorf("a module the image does not allow: %q", got)
	}
	if got := modulesFor(bootEffective(t, nil, [2]string{"/interface/bridge", "br0"}), allow); got != "bridge\n" {
		t.Errorf("%q", got)
	}
}

func TestSettingsStatusShowsLockNowAndNextBoot(t *testing.T) {
	s, conf, d := bootSub(t)
	os.MkdirAll(filepath.Dir(conf), 0o755)
	os.WriteFile(conf, []byte("MODULE_LOCK=no\nPRELOAD_MODULES=all\n"), 0o644)
	st, err := s.settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st["module-lock-active"] != true || st["module-lock-next-boot"] != false || st["preload-next-boot"] != "all" {
		t.Errorf("%v", st)
	}
	os.WriteFile(filepath.Join(d, "proc", "sys", "kernel", "modules_disabled"), []byte("0\n"), 0o644)
	if st, _ := s.settings(context.Background()); st["module-lock-active"] != false {
		t.Errorf("%v", st)
	}
	// No boot file: the next-boot fields are empty, not guessed.
	if st, _ := New(Options{Proc: filepath.Join(d, "proc")}).settings(context.Background()); st["module-lock-next-boot"] != nil || st["preload-next-boot"] != "" {
		t.Errorf("%v", st)
	}
}

// A commit that makes the first interface of a kind whose driver isn't loaded, on a sealed kernel, is
// warned (W-SETTINGS-1) before the apply fails with "operation not supported" (UPD-MOD-1). Its controls:
// the driver loaded, the kernel not sealed, no row of that kind, and a module the image doesn't carry.
func TestAnInterfaceWhoseDriverIsNotLoadedIsWarned(t *testing.T) {
	s, _, d := bootSub(t)
	s.o.Sys = filepath.Join(d, "sys")
	os.MkdirAll(filepath.Join(s.o.Sys, "module", "wireguard"), 0o755) // loaded
	cfg := bootEffective(t, nil, [2]string{"/interface/bridge", "br-lab"}, [2]string{"/interface/wireguard", "wg0"}).Config
	ws := s.ModuleWarnings(cfg)
	if len(ws) != 1 || ws[0].Code != "W-SETTINGS-1" || ws[0].Path != "/interface/bridge" || ws[0].ID != "br-lab" || ws[0].Severity != schema.SevWarning {
		t.Fatalf("%+v", ws)
	}
	for _, want := range []string{"bridge driver", "(bridge)", "preload-modules=all", "module-lock=no"} {
		if !strings.Contains(ws[0].Message, want) {
			t.Errorf("the warning lacks %q: %s", want, ws[0].Message)
		}
	}
	// Control: the driver is loaded.
	os.MkdirAll(filepath.Join(s.o.Sys, "module", "bridge"), 0o755)
	if ws := s.ModuleWarnings(cfg); len(ws) != 0 {
		t.Errorf("a loaded driver: %+v", ws)
	}
	os.RemoveAll(filepath.Join(s.o.Sys, "module", "bridge"))
	// Control: no bridge row.
	if ws := s.ModuleWarnings(bootEffective(t, nil, [2]string{"/interface/wireguard", "wg0"}).Config); len(ws) != 0 {
		t.Errorf("no row of the kind: %+v", ws)
	}
	// Control: not sealed, so a load would work.
	os.WriteFile(filepath.Join(d, "proc", "sys", "kernel", "modules_disabled"), []byte("0\n"), 0o644)
	if ws := s.ModuleWarnings(cfg); len(ws) != 0 {
		t.Errorf("an open kernel: %+v", ws)
	}
	// A module the image doesn't carry is never named: nothing to say about it.
	os.WriteFile(filepath.Join(d, "proc", "sys", "kernel", "modules_disabled"), []byte("1\n"), 0o644)
	os.WriteFile(s.o.ModulesAllow, []byte("wireguard\n"), 0o644)
	if ws := s.ModuleWarnings(cfg); len(ws) != 0 {
		t.Errorf("a module not in the image: %+v", ws)
	}
}

// The four things the config can ask for whose driver was in no map (A-4050): a loopback
// row (dummy), an HA instance with use-vmac (macvlan), a container with a network (veth) and a route
// or filter naming bbr (tcp_bbr). Each is in the next boot's list and is warned on a sealed box with the
// driver not loaded; each has a control that asks for nothing: the same object with the field off.
func TestDriversTheConfigAsksForAreListedAndWarned(t *testing.T) {
	s, _, d := bootSub(t)
	s.o.Sys = filepath.Join(d, "sys")
	allow := map[string]bool{"dummy": true, "macvlan": true, "veth": true, "tcp_bbr": true}
	os.WriteFile(s.o.ModulesAllow, []byte("dummy\nmacvlan\nveth\ntcp_bbr\n"), 0o644)
	row := func(path, id string, kv ...any) *schema.Effective {
		reg, err := all.Registry()
		if err != nil {
			t.Fatal(err)
		}
		e := &schema.Effective{Registry: reg, Config: schema.EmptyConfig()}
		b := e.Config.Edit()
		r := schema.NewRow(id, "")
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == nil {
				continue
			}
			fld := kv[i].(string)
			if fld == "network" { // a reference checks its target; the text of a name is the same value
				fld = "name"
			}
			val, err := e.Registry.Object(path).Field(fld).Type.Normalize(kv[i+1])
			if err != nil {
				t.Fatal(err)
			}
			r = r.With(kv[i].(string), val)
		}
		b.Put(path, r)
		e.Config = b.Done()
		return e
	}
	cases := []struct {
		name, path, field, mod string
		on, off                any
	}{
		{"loopback", "/interface/loopback", "", "dummy", nil, nil},
		{"virtual MAC", "/system/ha/vrrp", "use-vmac", "macvlan", true, false},
		{"container network", "/container", "network", "veth", "net1", nil},
		{"route congestion control", "/ip/route", "congctl", "tcp_bbr", "bbr", "cubic"},
		{"IPv6 route congestion control", "/ipv6/route", "congctl", "tcp_bbr", "bbr", "cubic"},
		{"filter congestion control", "/routing/filter", "set-congctl", "tcp_bbr", "bbr", "reno"},
	}
	for _, c := range cases {
		var on, off *schema.Effective
		if c.field == "" {
			on, off = row(c.path, "x"), row("/system/console", schema.SingletonID)
		} else {
			on, off = row(c.path, "x", c.field, c.on), row(c.path, "x", c.field, c.off)
		}
		if got := modulesFor(on, allow); got != c.mod+"\n" {
			t.Errorf("%s: the next boot's list is %q, want %q", c.name, got, c.mod)
		}
		if got := modulesFor(off, allow); got != "" {
			t.Errorf("%s control: asking for nothing lists %q", c.name, got)
		}
		// With no allow list read, a built-in congestion control (cubic, reno) is still not a module.
		if got := modulesFor(off, nil); got != "" {
			t.Errorf("%s control: with no allow list, asking for nothing lists %q", c.name, got)
		}
		ws := s.ModuleWarnings(on.Config)
		if len(ws) != 1 || ws[0].Code != "W-SETTINGS-1" || ws[0].Path != c.path || !strings.Contains(ws[0].Message, c.mod) {
			t.Errorf("%s: %+v", c.name, ws)
		}
		if ws := s.ModuleWarnings(off.Config); len(ws) != 0 {
			t.Errorf("%s control: %+v", c.name, ws)
		}
		os.MkdirAll(filepath.Join(s.o.Sys, "module", c.mod), 0o755) // loaded: nothing to say
		if ws := s.ModuleWarnings(on.Config); len(ws) != 0 {
			t.Errorf("%s loaded: %+v", c.name, ws)
		}
		os.RemoveAll(filepath.Join(s.o.Sys, "module", c.mod))
	}
}

// The shared cause, held for every driver the image carries: each module that the allow list names
// in its tunnel, PPP, interface and TCP groups, and is not loaded at every boot, is either asked for by the map or
// the field rules (so a config that needs it lists it), or is in the exemptions below with the reason. A driver
// added to the image with no row to ask for it, and no word here, fails.
func TestEveryDriverTheImageCarriesIsMappedOrExempt(t *testing.T) {
	b, err := os.ReadFile("../../../image/modules.allow")
	if err != nil {
		t.Fatal(err)
	}
	asked := map[string]bool{}
	for _, mods := range moduleMap {
		for _, m := range mods {
			asked[m] = true
		}
	}
	samples := map[string]string{"use-vmac": "true", "network": "net", "congctl": "bbr", "set-congctl": "bbr"}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range fieldNeeds {
		val, err := reg.Object(n.path).Field(n.field).Type.Normalize(map[string]any{"use-vmac": true, "network": "x", "congctl": "bbr", "set-congctl": "bbr"}[n.field])
		if n.field == "network" { // a reference checks its target; the text of a name is the same value
			val, err = reg.Object(n.path).Field("name").Type.Normalize("x")
		}
		if err != nil {
			t.Fatalf("%s %s: %v (%s)", n.path, n.field, err, samples[n.field])
		}
		for _, m := range n.mods(val) {
			asked[m] = true
		}
	}
	exempt := map[string]string{
		"l2tp_eth": "an L2TP Ethernet pseudowire has no object in the config",
		"tun":      "a tun device is opened by an addon that brings its own tunnel, which loads nothing after the seal: the addon's own requirement",
		"vrf":      "VRFs are refused until they exist (routing/route vrf)",
	}
	in := false
	var unasked []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "# ") {
			h := strings.TrimPrefix(l, "# ")
			in = strings.HasPrefix(h, "Tunnels") || strings.HasPrefix(h, "PPP") || strings.HasPrefix(h, "Interfaces") || strings.HasPrefix(h, "TCP")
			continue
		}
		f := strings.Fields(l)
		if !in || len(f) == 0 || (len(f) > 1 && f[1] == "core") {
			continue
		}
		if !asked[f[0]] && exempt[f[0]] == "" {
			unasked = append(unasked, f[0])
		}
	}
	if len(unasked) > 0 {
		t.Errorf("modules the image carries that no config asks for, and no exemption names: %v", unasked)
	}
	// Control: each exemption is a module the image does carry, so an entry cannot outlive its module.
	for m := range exempt {
		if !strings.Contains(string(b), "\n"+m+"\n") {
			t.Errorf("the exemption %s is not in the allow list", m)
		}
	}
}
