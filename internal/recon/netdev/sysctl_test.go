package netdev

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A namespace other than the first has no neigh/default. The kernel's own value there isn't
// drift, as nothing was asked of it, but one that was set is, and so is any other missing key.
func TestMissingNeighDefaults(t *testing.T) {
	const k = "ipv4/neigh/default/gc_stale_time"
	if defaultGlobals()[k] != "60" {
		t.Fatalf("the kernel's gc_stale_time is 60, and the defaults have %q", defaultGlobals()[k])
	}
	actual := Values{"ipv4/ip_forward": "1"}
	if ds := driftValues("global settings", Values{k: "60"}, actual); len(ds) != 0 {
		t.Errorf("the default where there's no neigh/default: %+v", ds)
	}
	if ds := driftValues("global settings", Values{k: "120"}, actual); len(ds) != 1 || ds[0].Got != "not in this kernel" {
		t.Errorf("a value that was set, where there's no neigh/default, should be reported: %+v", ds)
	}
	if ds := driftValues("global settings", Values{"ipv4/ipfrag_time": "30"}, actual); len(ds) != 1 {
		t.Errorf("any other missing key, even at its default, should be reported: %+v", ds)
	}
}

// A stable secret is planned by reference and keyed hash alone (A-201): written when the kernel has
// none, another, or one from another reference, and not when it holds what's on record. Taking it
// out puts back the mode from before, which is all the kernel can take back. Nothing planned holds
// a value, as the plan never sees one.
func TestStableSecretPlan(t *testing.T) {
	const ref, other = "secret:01J0000000000000000000000S", "secret:01J0000000000000000000000T"
	want := Values{"ipv6/conf/%s/disable_ipv6": "0"}
	d := &SysctlDesired{Default: want, Rows: map[string]Values{"e1": want}, Secrets: map[string]string{"e1": ref}}
	on := func(hash string, rec SecretApplied) *SysctlActual {
		return &SysctlActual{Ifaces: map[string]IfaceValues{"e1": {Exists: true, Values: Values{"ipv6/conf/%s/disable_ipv6": "0", "ipv4/conf/%s/arp_ignore": "0"}, SecretHash: hash, Secret: rec}}}
	}
	s := &SysctlIf{}
	plan := func(a *SysctlActual) []recon.Op { return s.Plan(d, a) }
	held := SecretApplied{Ref: ref, Hash: "h1", ModeBefore: "0"}
	if ops := plan(on("h1", held)); len(ops) != 0 {
		t.Errorf("the kernel holds the row's secret, and the plan is %v", ops)
	}
	for _, c := range []struct {
		why  string
		hash string
		rec  SecretApplied
	}{
		{"the kernel has none", "", held},
		{"the kernel has another", "h2", held},
		{"another reference is on record", "h1", SecretApplied{Ref: other, Hash: "h1"}},
		{"nothing is on record", "h1", SecretApplied{}},
	} {
		ops := plan(on(c.hash, c.rec))
		if len(ops) != 1 {
			t.Fatalf("%s: %v", c.why, ops)
		}
		a := ops[0].Data.(sysctlAction)
		if a.Secret != ref || !a.Regen || ops[0].Impact != schema.Flap {
			t.Errorf("%s: %+v, impact %v", c.why, a, ops[0].Impact)
		}
		if !strings.Contains(ops[0].Detail, "stable_secret") || strings.Contains(ops[0].Detail, "secret:") {
			t.Errorf("%s: detail %q should name the setting and nothing of its value", c.why, ops[0].Detail)
		}
	}
	// A row's own mode goes back on after the secret, which turns it to stable-privacy.
	withMode := Values{"ipv6/conf/%s/disable_ipv6": "0", fileAddrGenMode: "0"}
	d.Rows["e1"] = withMode
	a := on("", held)
	st := a.Ifaces["e1"]
	st.Values[fileAddrGenMode] = "0"
	a.Ifaces["e1"] = st
	ops := s.Plan(d, a)
	if len(ops) != 1 || ops[0].Data.(sysctlAction).Writes["ipv6/conf/e1/addr_gen_mode"] != "0" {
		t.Errorf("a secret with addr-gen-mode set should write the mode after it: %+v", ops)
	}
	// Taken out: the mode from before goes back, and the record is let go.
	d.Rows["e1"] = want
	delete(d.Secrets, "e1")
	ops = plan(on("h1", held))
	if len(ops) != 1 {
		t.Fatalf("a secret taken out: %v", ops)
	}
	if x := ops[0].Data.(sysctlAction); !x.Forget || x.Secret != "" || x.Writes["ipv6/conf/e1/addr_gen_mode"] != "0" {
		t.Errorf("a secret taken out should forget it and put the mode back: %+v", x)
	}
	// With no IPv6 there's nothing to write it to.
	noV6 := &SysctlActual{Ifaces: map[string]IfaceValues{"e1": {Exists: true, Values: Values{"ipv4/conf/%s/arp_ignore": "0"}}}}
	d.Secrets["e1"] = ref
	if ops := s.Plan(d, noV6); len(ops) != 0 {
		t.Errorf("with no IPv6 the secret can't be written: %v", ops)
	}
	if got := secretState(ref, IfaceValues{SecretHash: "h1", Secret: held}); got != "set" {
		t.Errorf("state %q", got)
	}
	if got := secretState("", IfaceValues{SecretHash: "h1"}); got != "kept" {
		t.Errorf("state %q", got)
	}
}

// A setting the kernel has no file for is skipped by the writer, so the commit
// succeeds. It has to be said, and only for what is missing, not for what the kernel has.
func TestMissingSettingIsAlerted(t *testing.T) {
	want := Values{
		"ipv4/tcp_fwmark_accept":            "1",
		"ipv4/ip_forward":                   "1",
		"ipv6/conf/all/accept_source_route": "-1",
		"ipv4/neigh/default/gc_stale_time":  "60", // the kernel's own value, missing outside the first namespace
	}
	have := Values{"ipv4/ip_forward": "1", "ipv6/conf/all/accept_source_route": "-1"}
	got := missingSettingAlerts(want, have)
	if len(got) != 1 || got[0].Kind != "sysctl-missing" || !strings.Contains(got[0].Detail, "ipv4/tcp_fwmark_accept") {
		t.Fatalf("alerts %+v", got)
	}
	for _, not := range []string{"ip_forward", "accept_source_route", "gc_stale_time"} {
		if strings.Contains(got[0].Detail, not) {
			t.Errorf("%s is there or is the kernel's own default, and is in the alert: %q", not, got[0].Detail)
		}
	}
	// Controls: the kernel has everything, and an IPv6 key on a box with no IPv6 at all.
	if a := missingSettingAlerts(want, mergeValues(have, Values{"ipv4/tcp_fwmark_accept": "0"})); len(a) != 0 {
		t.Errorf("nothing is missing: %+v", a)
	}
	if a := missingSettingAlerts(Values{"ipv6/conf/all/accept_source_route": "-1"}, Values{"ipv4/ip_forward": "1"}); len(a) != 0 {
		t.Errorf("no IPv6 at all is the addresses' to report: %+v", a)
	}
	// A key wanted at a non-default value that the kernel lacks counts, IPv6 included.
	a := missingSettingAlerts(Values{"ipv6/fib_multipath_hash_policy": "1"}, Values{"ipv6/conf/all/forwarding": "1"})
	if len(a) != 1 || !strings.Contains(a[0].Detail, "ipv6/fib_multipath_hash_policy") {
		t.Errorf("an IPv6 setting missing on a box with IPv6: %+v", a)
	}
}
