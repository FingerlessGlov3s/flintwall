package keepalived

import (
	"strings"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var opts = Options{FIFO: "/run/flintwall/ha/vrrp.fifo", TrackFile: "/run/flintwall/ha/track"}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs from what's generated:\n%s", name, got)
	}
}

// The reference pair on both families: two LAN instances, IPv4 and IPv6, and a WAN with unicast to
// the peer and a virtual MAC.
func TestGoldenPair(t *testing.T) {
	rows := hatest.Pair().
		Set(hatest.WAN4, hatest.M{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2", "unicast-min-ttl": 255, "use-vmac": true, "garp-refresh": 60, "garp-interval": "5ms"}).
		Set(hatest.LAN6, hatest.M{"na-interval": "20ms", "advert-interval": "500ms"})
	for _, p := range rows.Problems(t) {
		t.Fatalf("the golden config isn't valid: %v", p)
	}
	golden(t, "pair.conf", Render(rows.Effective(t), opts))
}

// Forbidden in every output, whatever the config: scripts, no_accept, strict mode, firewall
// keywords, an initial MASTER, and a version other than 3.
var forbidden = regexp.MustCompile(`(?m)^\s*(notify(_master|_backup|_fault|_stop)?\s|vrrp_script|track_script|script_user|enable_script_security|no_accept|vrrp_strict|strict_mode|vrrp_iptables|vrrp_ipsets|nftables|vrrp_nftables|state MASTER|version 2|virtual_routes|virtual_rules|use_vmac_addr|use_ipvlan|smtp_alert|enable_dbus|enable_snmp)`)

func TestNeverForbidden(t *testing.T) {
	variants := []hatest.Rows{
		hatest.Pair(),
		hatest.Pair().Set(hatest.LAN4, hatest.M{"preempt": true, "preempt-delay": 10}),
		hatest.Pair().Set(hatest.WAN4, hatest.M{"use-vmac": true, "vmac-xmit-base": true}),
		hatest.Pair().Set("/system/ha", hatest.M{"rt-priority": 50, "nice": -5, "startup-delay": 3}),
	}
	for i, rows := range variants {
		for _, hold := range []bool{false, true} {
			o := opts
			o.HoldPreempt = hold
			out := Render(rows.Effective(t), o)
			if m := forbidden.FindString(out); m != "" {
				t.Errorf("variant %d holds %q", i, m)
			}
			for _, must := range []string{"version 3", "accept", "state BACKUP", "track_file {", "vrrp_notify_fifo ", "fifo_write_vrrp_states_on_reload"} {
				if !strings.Contains(out, must) {
					t.Errorf("variant %d lacks %q", i, must)
				}
			}
			if strings.Count(out, "vrrp_instance ") != strings.Count(out, "state BACKUP") {
				t.Errorf("variant %d: an instance without state BACKUP", i)
			}
		}
	}
}

// The forbidden pattern has to be able to match, or the test above proves nothing.
func TestForbiddenMatches(t *testing.T) {
	for _, bad := range []string{"    no_accept\n", "    vrrp_strict\n", "    state MASTER\n", "vrrp_script chk {\n", "    notify_master /bin/sh\n"} {
		if !forbidden.MatchString(bad) {
			t.Errorf("%q isn't caught", bad)
		}
	}
}

func TestDeterministic(t *testing.T) {
	a := Render(hatest.Pair().Effective(t), opts)
	if b := Render(hatest.Pair().Shuffled().Effective(t), opts); a != b {
		t.Error("row order changed the output")
	}
	if b := Render(hatest.Pair().Set(hatest.LAN4, hatest.M{"name": "renamed"}).Effective(t), opts); strings.Replace(b, "# renamed", "# lan4", 1) != a {
		t.Error("a rename changed more than the comment")
	}
	// An unrelated commit: an address elsewhere.
	if b := Render(hatest.Pair().With(hatest.Row{Path: "/ip/address", Fields: hatest.M{"interface": "dmz0", "address": "192.0.2.129/25"}}).Effective(t), opts); a != b {
		t.Error("an unrelated row changed the output")
	}
}

func instance(out, id string) string {
	i := strings.Index(out, "vrrp_instance "+InstanceName(id)+" {")
	if i < 0 {
		return ""
	}
	j := strings.Index(out[i:], "\n}\n")
	return out[i : i+j]
}

// Each setting's line appears, and changes with its value.
func TestEverySetting(t *testing.T) {
	cases := []struct {
		id     string
		fields hatest.M
		want   string
	}{
		{hatest.LAN4, hatest.M{"priority": 150}, "priority 150"},
		{hatest.LAN4, hatest.M{"virtual-router-id": 77}, "virtual_router_id 77"},
		{hatest.LAN4, hatest.M{"advert-interval": "250ms"}, "advert_int 0.25"},
		{hatest.LAN4, hatest.M{"advert-interval": "3s"}, "advert_int 3"},
		{hatest.LAN4, hatest.M{"preempt": true, "preempt-delay": 42}, "preempt_delay 42"},
		{hatest.LAN4, hatest.M{"virtual-address-extra": []any{"192.0.2.77/24"}}, "virtual_ipaddress_excluded {\n        192.0.2.77/24 dev lan0"},
		{hatest.LAN4, hatest.M{"track-interface": []any{"lan1"}}, "lan1 weight 0"},
		{hatest.LAN4, hatest.M{"use-vmac": true}, "use_vmac fwv1-4"},
		{hatest.LAN6, hatest.M{"use-vmac": true, "vmac-xmit-base": true}, "use_vmac fwv1-6\n    vmac_xmit_base"},
		{hatest.LAN4, hatest.M{"garp-delay": 9}, "garp_master_delay 9"},
		{hatest.LAN4, hatest.M{"garp-repeat": 7}, "garp_master_repeat 7"},
		{hatest.LAN4, hatest.M{"garp-refresh": 30}, "garp_master_refresh 30"},
		{hatest.LAN4, hatest.M{"garp-refresh-repeat": 3}, "garp_master_refresh_repeat 3"},
		{hatest.LAN4, hatest.M{"garp-lower-prio-delay": 9}, "garp_lower_prio_delay 9"},
		{hatest.LAN4, hatest.M{"garp-lower-prio-repeat": 7}, "garp_lower_prio_repeat 7"},
		{hatest.LAN4, hatest.M{"garp-interval": "10ms"}, "garp_interval 0.01"},
		{hatest.LAN6, hatest.M{"na-interval": "2ms"}, "gna_interval 0.002"},
		{hatest.LAN4, hatest.M{"lower-prio-no-advert": true}, "lower_prio_no_advert"},
		{hatest.WAN4, hatest.M{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2"}, "unicast_src_ip 203.0.113.2"},
		{hatest.WAN4, hatest.M{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2", "unicast-max-ttl": 255}, "203.0.113.3 max_ttl 255"},
		{hatest.WAN4, hatest.M{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2", "unicast-ttl": 64}, "unicast_ttl 64"},
		{hatest.WAN4, hatest.M{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2", "unicast-fault-no-peer": true}, "unicast_fault_no_peer"},
		{hatest.WAN4, hatest.M{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2"}, "check_unicast_src"},
	}
	for _, c := range cases {
		base := instance(Render(hatest.Pair().Effective(t), opts), c.id)
		got := instance(Render(hatest.Pair().Set(c.id, c.fields).Effective(t), opts), c.id)
		if !strings.Contains(got, c.want) {
			t.Errorf("%v: %q missing from\n%s", c.fields, c.want, got)
		}
		if strings.Contains(base, c.want) {
			t.Errorf("%v: %q is there at the default too, so the test proves nothing", c.fields, c.want)
		}
	}
	// higher-prio-send-advert is on by default (A-1369): the line is there, and gone when it is off.
	if got := instance(Render(hatest.Pair().Effective(t), opts), hatest.LAN4); !strings.Contains(got, "higher_prio_send_advert") {
		t.Error("higher-prio-send-advert is on by default and isn't written")
	}
	if got := instance(Render(hatest.Pair().Set(hatest.LAN4, hatest.M{"higher-prio-send-advert": false}).Effective(t), opts), hatest.LAN4); strings.Contains(got, "higher_prio_send_advert") {
		t.Error("higher-prio-send-advert=no still wrote it")
	}
	// check-unicast-src off.
	if got := instance(Render(hatest.Pair().Set(hatest.WAN4, hatest.M{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2", "check-unicast-src": false}).Effective(t), opts), hatest.WAN4); strings.Contains(got, "check_unicast_src") {
		t.Error("check-unicast-src=no still wrote it")
	}
	// Globals.
	g := Render(hatest.Pair().Set("/system/ha", hatest.M{"rt-priority": 50, "nice": -5, "startup-delay": 3}).Effective(t), opts)
	for _, want := range []string{"vrrp_rt_priority 50", "vrrp_priority -5", "vrrp_startup_delay 3"} {
		if !strings.Contains(g, want) {
			t.Errorf("%q missing", want)
		}
	}
	if g := Render(hatest.Pair().Set(hatest.LAN4, hatest.M{"sync-group": "grp"}).Set(hatest.LAN6, hatest.M{"sync-group": "grp"}).Set(hatest.WAN4, hatest.M{"sync-group": "grp"}).Effective(t), opts); !strings.Contains(g, "vrrp_sync_group grp {") {
		t.Error("sync-group isn't the group's name")
	}
}

// preempt=no, the default, and a held preempt both write nopreempt; preempt=yes on a ready box
// writes the delay (A-392).
func TestPreempt(t *testing.T) {
	def := instance(Render(hatest.Pair().Effective(t), opts), hatest.LAN4)
	if !strings.Contains(def, "nopreempt") || strings.Contains(def, "preempt_delay") {
		t.Errorf("the default isn't nopreempt:\n%s", def)
	}
	on := hatest.Pair().Set(hatest.LAN4, hatest.M{"preempt": true})
	if got := instance(Render(on.Effective(t), opts), hatest.LAN4); strings.Contains(got, "nopreempt") || !strings.Contains(got, "preempt_delay 300") {
		t.Errorf("preempt=yes on a ready box:\n%s", got)
	}
	held := opts
	held.HoldPreempt = true
	if got := instance(Render(on.Effective(t), held), hatest.LAN4); !strings.Contains(got, "nopreempt") {
		t.Errorf("preempt held back isn't nopreempt:\n%s", got)
	}
}

// Every instance is in the one group and tracks the control plane's file, and a disabled one is
// left out.
func TestGroupAndTracking(t *testing.T) {
	out := Render(hatest.Pair().Set(hatest.WAN4, hatest.M{"disabled": true}).Effective(t), opts)
	if strings.Contains(out, InstanceName(hatest.WAN4)) {
		t.Error("a disabled instance was written")
	}
	if strings.Count(out, "fw_track weight 0") != 2 {
		t.Errorf("each instance should track the file once:\n%s", out)
	}
	if !strings.Contains(out, "file /run/flintwall/ha/track") {
		t.Error("the track file's path is missing")
	}
}

// A global IPv6 VIP beside the box's own address in its prefix goes in as /128, as BIRD drops a
// prefix when a second address of it is removed (the lab's standby stopped announcing its LAN).
// The controls: a global VIP with no own address beside it, a link-local VIP (M12-7) and the IPv4
// one keep their length.
func TestIPv6VIPHostLength(t *testing.T) {
	got := Render(hatest.Pair().Effective(t), opts)
	for _, want := range []string{"2001:db8:1::1/128 dev lan0", "fe80::1/64 dev lan0", "192.0.2.1/24 dev lan0"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q:\n%s", want, got)
		}
	}
	var alone hatest.Rows
	for _, r := range hatest.Pair() {
		if r.Path == "/ipv6/address" && r.Fields["address"] == "2001:db8:1::2/64" {
			continue
		}
		alone = append(alone, r)
	}
	if got := Render(alone.Effective(t), opts); !strings.Contains(got, "2001:db8:1::1/64 dev lan0") {
		t.Errorf("with no own address in its prefix:\n%s", got)
	}
}

// keepalived's config test refuses a sync group of one (exit 5, "Sync group flintwall has only 1
// virtual router(s)", read on the image's keepalived 2.4.3): one instance is written with no group,
// two or more in one. Found by OS test 47, the first HA pair on a box built from the image.
func TestASyncGroupHasTwoOrMoreInstances(t *testing.T) {
	one := Render(hatest.Pair().Without(hatest.LAN6).Without(hatest.WAN4).Effective(t), opts)
	if strings.Contains(one, "vrrp_sync_group") {
		t.Errorf("one instance has a sync group:\n%s", one)
	}
	if strings.Count(one, "vrrp_instance ") != 1 {
		t.Fatalf("control: expected one instance:\n%s", one)
	}
	two := Render(hatest.Pair().Without(hatest.WAN4).Effective(t), opts)
	if !strings.Contains(two, "vrrp_sync_group flintwall {") {
		t.Errorf("two instances have no sync group:\n%s", two)
	}
	if DropLoneSyncGroup(two) != two {
		t.Error("DropLoneSyncGroup changed a group of two")
	}
}

func TestDropLoneSyncGroup(t *testing.T) {
	in := "global_defs {\n}\n\nvrrp_sync_group flintwall {\n\tgroup {\n\t\tfw_a\n\t}\n}\n\nvrrp_instance fw_a {\n}\n"
	want := "global_defs {\n}\n\nvrrp_instance fw_a {\n}\n"
	if got := DropLoneSyncGroup(in); got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	empty := strings.Replace(in, "\t\tfw_a\n", "", 1)
	if got := DropLoneSyncGroup(empty); got != want {
		t.Errorf("an empty group: got\n%q", got)
	}
}
