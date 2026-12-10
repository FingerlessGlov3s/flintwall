package fw

import (
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// ctConfig is a config whose /firewall/conntrack row has these fields set.
func ctConfig(t *testing.T, fields map[string]any) *schema.Effective {
	t.Helper()
	row := schema.NewRow(schema.SingletonID, "")
	for k, v := range fields {
		val, err := fwschema.Conntrack.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		row = row.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(fwschema.CTPath, row)
	return &schema.Effective{Config: b.Done()}
}

// allWritable is a box whose namespace can write every conntrack sysctl, as the initial one can,
// with ram of memory.
func allWritable(ram uint64) *Conntrack {
	w := map[string]bool{}
	for _, k := range ctKeys {
		w[k] = true
	}
	return &Conntrack{writable: w, ram: ram, maxDefault: memoryRule(ram)}
}

func desired(t *testing.T, s *Conntrack, e *schema.Effective) CTDesired {
	t.Helper()
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	return d.(CTDesired)
}

// A-822: every field is wanted, set or not, so a setting removed takes the kernel back to its default
// rather than leaving the old value. Unset: the catalogue's default, and for max-entries, buckets and
// expect-max their rules from RAM. Then a setting is made and removed, and the plan against the
// kernel as that setting left it puts each back. The control is the set value wanted while set.
func TestEveryConntrackFieldIsWritten(t *testing.T) {
	const ram = 24 << 30
	s := allWritable(ram)
	d := desired(t, s, ctConfig(t, nil))
	for field, key := range ctKeys {
		if _, ok := d[key]; !ok {
			t.Errorf("%s (%s) isn't written when unset", field, key)
		}
	}
	for key, want := range map[string]string{
		"nf_conntrack_tcp_timeout_established": "432000", "nf_conntrack_udp_timeout": "30", "nf_conntrack_tcp_timeout_time_wait": "120",
		"nf_conntrack_tcp_be_liberal": "0", "nf_conntrack_log_invalid": "0", "nf_conntrack_events": "2", "nf_conntrack_tcp_loose": "1",
		"nf_conntrack_acct": "1", "nf_conntrack_timestamp": "1", "nf_conntrack_frag6_high_thresh": "4194304", "nf_conntrack_tcp_max_retrans": "3",
		// 24 GiB / 16 KiB; buckets follows it, within its range; expect-max is the kernel's boot value
		"nf_conntrack_max": "1572864", "nf_conntrack_buckets": "1048576", "nf_conntrack_expect_max": "4096",
	} {
		if d[key] != want {
			t.Errorf("unset %s is wanted as %q, want %q", key, d[key], want)
		}
	}

	// Set, then removed: what the kernel has after the setting is put back
	set := ctConfig(t, map[string]any{"tcp-established-timeout": 1000, "udp-timeout": 45, "buckets": 32768, "liberal-tcp-tracking": true, "log-invalid": "6"})
	ds := desired(t, s, set)
	for key, want := range map[string]string{"nf_conntrack_tcp_timeout_established": "1000", "nf_conntrack_udp_timeout": "45", "nf_conntrack_buckets": "32768",
		"nf_conntrack_tcp_be_liberal": "1", "nf_conntrack_log_invalid": "6"} {
		if ds[key] != want {
			t.Errorf("set %s is wanted as %q, want %q", key, ds[key], want)
		}
	}
	left := CTActual{}
	for k, v := range ds {
		left[k] = v
	}
	ops := s.Plan(d, left)
	put := map[string]string{}
	for _, o := range ops {
		put[o.Object] = o.Data.(string)
	}
	for key, want := range map[string]string{"nf_conntrack_tcp_timeout_established": "432000", "nf_conntrack_udp_timeout": "30", "nf_conntrack_buckets": "1048576",
		"nf_conntrack_tcp_be_liberal": "0", "nf_conntrack_log_invalid": "0"} {
		if put[key] != want {
			t.Errorf("removing the setting doesn't put %s back to %s: %q", key, want, put[key])
		}
	}
	if len(ops) != 5 {
		t.Errorf("removing five settings plans %d writes: %v", len(ops), ops)
	}
}

// A-822: buckets unset follows max-entries, set or by its rule, within buckets' range and as the
// kernel rounds it, so W-FW-21's ratio holds for the defaults.
func TestBucketsFollowMaxEntries(t *testing.T) {
	s := allWritable(4 << 30)
	if got := desired(t, s, ctConfig(t, nil))["nf_conntrack_buckets"]; got != "262144" {
		t.Errorf("4 GiB: buckets %s, want 262144, as max-entries", got)
	}
	want := strconv.FormatInt(kernelBuckets(100000), 10)
	if got := desired(t, s, ctConfig(t, map[string]any{"max-entries": 100000}))["nf_conntrack_buckets"]; got != want {
		t.Errorf("max-entries=100000: buckets %s, want %s", got, want)
	}
	if got := desired(t, s, ctConfig(t, map[string]any{"max-entries": 500}))["nf_conntrack_buckets"]; got != "1024" {
		t.Errorf("max-entries=500: buckets %s, want the least, 1024", got)
	}
	if got := desired(t, s, ctConfig(t, map[string]any{"max-entries": 100000, "buckets": 65536}))["nf_conntrack_buckets"]; got != "65536" {
		t.Errorf("buckets set: %s, want 65536", got)
	}
}

// A-822: the kernel's own boot sizes, which expect-max's default follows, measured on the lab's 24 GiB
// VMs as 262,144 buckets and 4,096 expectations.
func TestExpectMaxIsTheKernelsBootValue(t *testing.T) {
	for _, c := range []struct {
		ram     uint64
		buckets int64
		expect  int64
	}{{24 << 30, 262144, 4096}, {2 << 30, 65536, 1024}, {512 << 20, 4096, 64}, {64 << 20, 1024, 16}} {
		if b := kernelBootBuckets(c.ram); b != c.buckets {
			t.Errorf("%d MiB: boot buckets %d, want %d", c.ram>>20, b, c.buckets)
		}
		if e := ctRuleDefault("expect-max", 0, c.ram); e != c.expect {
			t.Errorf("%d MiB: expect-max %d, want %d", c.ram>>20, e, c.expect)
		}
	}
}

// A-822: where the namespace can't write a sysctl, as a test's box can't write the host's buckets,
// an unset field is left to the kernel, and a set one is still wanted, so its write fails and says so.
// The control is the same config where everything is writable.
func TestUnwritableDefaultsAreLeftToTheKernel(t *testing.T) {
	s := &Conntrack{writable: map[string]bool{"nf_conntrack_udp_timeout": true}, ram: 24 << 30}
	d := desired(t, s, ctConfig(t, map[string]any{"tcp-established-timeout": 1000}))
	if len(d) != 2 || d["nf_conntrack_udp_timeout"] != "30" || d["nf_conntrack_tcp_timeout_established"] != "1000" {
		t.Errorf("want only the writable default and the set field: %v", d)
	}
	if n := len(desired(t, allWritable(24<<30), ctConfig(t, nil))); n != len(ctKeys) {
		t.Errorf("all writable: %d wanted, want %d", n, len(ctKeys))
	}
}
