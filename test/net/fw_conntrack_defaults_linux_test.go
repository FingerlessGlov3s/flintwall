//go:build linux

package nettest

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	fwrecon "flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A-822 (CT-3): a /firewall/conntrack setting that's removed takes the kernel back to its default,
// where it used to leave the setting's value until a reboot. In the box's namespace: several fields
// set and read from the kernel (the control, that the setting took), then removed and read back as the
// catalogue's defaults; and a value put in the kernel behind the box's back, which the next reconcile
// pass puts back to the default, as it's drift now that the default is what's wanted. IPv4 and IPv6
// share these sysctls, except icmp and icmpv6, which are both read.
func TestConntrackSettingRemovedGoesBackToDefault(t *testing.T) {
	z := newThreeZones(t)
	set := obj{"tcp-established-timeout": 4000, "udp-timeout": 22, "icmp-timeout": 23, "icmpv6-timeout": 24, "liberal-tcp-tracking": true, "log-invalid": "6", "tcp-max-retrans": 5}
	keys := map[string][2]string{ // sysctl: set, default
		"tcp_timeout_established": {"4000", "432000"}, "udp_timeout": {"22", "30"}, "icmp_timeout": {"23", "30"}, "icmpv6_timeout": {"24", "30"},
		"tcp_be_liberal": {"1", "0"}, "log_invalid": {"6", "0"}, "tcp_max_retrans": {"5", "3"},
	}
	x := z.b.Begin()
	x.Set("/firewall/conntrack", "", set)
	x.apply()
	for k, v := range keys {
		if got := z.b.NS.Sysctl("net.netfilter.nf_conntrack_" + k); got != v[0] {
			t.Errorf("set: %s is %s, want %s", k, got, v[0])
		}
	}
	unset := obj{}
	for f := range set {
		unset[f] = nil
	}
	y := z.b.Begin()
	y.Set("/firewall/conntrack", "", unset)
	y.apply()
	for k, v := range keys {
		if got := z.b.NS.Sysctl("net.netfilter.nf_conntrack_" + k); got != v[1] {
			t.Errorf("removed: %s is %s, want the default %s", k, got, v[1])
		}
	}
	// Behind the box's back: the next pass, at most 30 seconds on, puts the default back
	z.b.NS.Run("sysctl", "-w", "net.netfilter.nf_conntrack_udp_timeout=77", "net.netfilter.nf_conntrack_tcp_timeout_time_wait=33")
	if got := z.b.NS.Sysctl("net.netfilter.nf_conntrack_udp_timeout"); got != "77" {
		t.Fatalf("the write behind the box's back didn't take: %s", got)
	}
	eventually(t, 45*time.Second, "udp-timeout and tcp-time-wait-timeout back at their defaults", func() bool {
		return z.b.NS.Sysctl("net.netfilter.nf_conntrack_udp_timeout") == "30" && z.b.NS.Sysctl("net.netfilter.nf_conntrack_tcp_timeout_time_wait") == "120"
	})
}

// A-822: buckets, max-entries and expect-max are the initial namespace's alone, so a box in a test
// can't write them, and this runs the conntrack subsystem itself in the initial namespace, as the box
// does, putting the VM's own values back after. buckets is set to 32,768 (the control: the kernel
// takes it at runtime) and removed, and the kernel reads back buckets as max-entries' RAM rule, within
// buckets' range, max-entries as its rule and expect-max as the kernel's boot value. A buckets left
// at 32,768 from before, by anything, is put back the same way.
func TestConntrackBucketsGoBackToTheirDefault(t *testing.T) {
	needRoot(t, "it writes the kernel's connection-tracking sysctls")
	const proc = "/proc/sys/net/netfilter/"
	read := func(k string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(proc, k))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	// Everything the subsystem may write here is put back as it was
	before := map[string]string{}
	entries, err := os.ReadDir(proc)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "nf_conntrack_") || strings.HasPrefix(e.Name(), "nf_flowtable_") {
			if b, err := os.ReadFile(filepath.Join(proc, e.Name())); err == nil {
				before[e.Name()] = strings.TrimSpace(string(b))
			}
		}
	}
	t.Cleanup(func() {
		// buckets first, as it rehashes; frag6's low before high can be refused, so twice
		for range 2 {
			for k, v := range before {
				_ = os.WriteFile(filepath.Join(proc, k), []byte(v), 0o644)
			}
		}
		for k, v := range before {
			if got, err := os.ReadFile(filepath.Join(proc, k)); err == nil && strings.TrimSpace(string(got)) != v {
				t.Errorf("%s not put back: %s, was %s", k, strings.TrimSpace(string(got)), v)
			}
		}
	})
	s := fwrecon.NewConntrack(nil)
	apply := func(fields obj) {
		t.Helper()
		b := schema.EmptyConfig().Edit()
		row := schema.NewRow(schema.SingletonID, "")
		for k, v := range fields {
			val, err := fwschema.Conntrack.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			row = row.With(k, val)
		}
		b.Put(fwschema.CTPath, row)
		e := &schema.Effective{Config: b.Done()}
		ctx := context.Background()
		s.Prepare(ctx, e)
		d, err := s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.Actual(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Apply(ctx, s.Plan(d, a)); err != nil {
			t.Fatal(err)
		}
		if drift := s.Verify(ctx, d); len(drift) > 0 {
			t.Errorf("drift after the apply: %v", drift)
		}
	}
	apply(obj{"buckets": 32768})
	if got := read("nf_conntrack_buckets"); got != "32768" {
		t.Fatalf("buckets=32768 isn't the kernel's: %s", got)
	}
	ram := memTotal(t)
	maxEntries := ram / 16384
	wantBuckets := min(max(maxEntries, 1024), 1<<20)
	per := uint64(os.Getpagesize() / 8)
	wantBuckets = (wantBuckets + per - 1) / per * per
	check := func(when string) {
		t.Helper()
		if got := read("nf_conntrack_buckets"); got != strconv.FormatUint(wantBuckets, 10) {
			t.Errorf("%s: buckets is %s, want %d, from max-entries' rule", when, got, wantBuckets)
		}
		if got := read("nf_conntrack_max"); got != strconv.FormatUint(maxEntries, 10) {
			t.Errorf("%s: max-entries is %s, want %d", when, got, maxEntries)
		}
		if ram > 4<<30 {
			if got := read("nf_conntrack_expect_max"); got != "4096" {
				t.Errorf("%s: expect-max is %s, want the kernel's boot value, 4096", when, got)
			}
		}
		if got := read("nf_conntrack_tcp_timeout_established"); got != "432000" {
			t.Errorf("%s: tcp-established-timeout is %s, want 432000", when, got)
		}
	}
	apply(obj{})
	check("removed")
	// Left at 32,768 by something else, with nothing set
	if err := os.WriteFile(filepath.Join(proc, "nf_conntrack_buckets"), []byte("32768"), 0o644); err != nil {
		t.Fatal(err)
	}
	apply(obj{})
	check("left by another")
}

// memTotal is the VM's memory, as the subsystem reads it.
func memTotal(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			n, _ := strconv.ParseUint(strings.Fields(rest)[0], 10, 64)
			return n << 10
		}
	}
	t.Fatal("no MemTotal")
	return 0
}
