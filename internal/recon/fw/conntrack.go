package fw

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Conntrack is /firewall/conntrack: one sysctl per setting, after the firewall, as the first ct rule
// is what brings most of them into being.
type Conntrack struct {
	f          *Firewall
	mu         sync.Mutex
	drops      earlyDrops
	refused    earlyDrops
	maxDefault uint64
	// ram is the box's memory, for expect-max's rule, and writable the sysctls this namespace can
	// write, which are the only ones an unset field is written to (A-822). Prepare reads both.
	ram      uint64
	writable map[string]bool
}

// NewConntrack builds the subsystem.
func NewConntrack(f *Firewall) *Conntrack { return &Conntrack{f: f} }

const ctProc = "/proc/sys/net/netfilter/"

// ctKeys maps settings to sysctls. A setting with no value here is left to the kernel.
var ctKeys = map[string]string{
	"max-entries": "nf_conntrack_max", "buckets": "nf_conntrack_buckets", "expect-max": "nf_conntrack_expect_max",
	"acct": "nf_conntrack_acct", "timestamp": "nf_conntrack_timestamp", "events": "nf_conntrack_events", "checksum": "nf_conntrack_checksum",
	"log-invalid": "nf_conntrack_log_invalid", "loose-tcp-tracking": "nf_conntrack_tcp_loose", "liberal-tcp-tracking": "nf_conntrack_tcp_be_liberal",
	"tcp-syn-sent-timeout": "nf_conntrack_tcp_timeout_syn_sent", "tcp-syn-received-timeout": "nf_conntrack_tcp_timeout_syn_recv",
	"tcp-established-timeout": "nf_conntrack_tcp_timeout_established", "tcp-fin-wait-timeout": "nf_conntrack_tcp_timeout_fin_wait",
	"tcp-close-wait-timeout": "nf_conntrack_tcp_timeout_close_wait", "tcp-last-ack-timeout": "nf_conntrack_tcp_timeout_last_ack",
	"tcp-time-wait-timeout": "nf_conntrack_tcp_timeout_time_wait", "tcp-close-timeout": "nf_conntrack_tcp_timeout_close",
	"tcp-max-retrans-timeout": "nf_conntrack_tcp_timeout_max_retrans", "tcp-unacked-timeout": "nf_conntrack_tcp_timeout_unacknowledged",
	"udp-timeout": "nf_conntrack_udp_timeout", "udp-stream-timeout": "nf_conntrack_udp_timeout_stream",
	"icmp-timeout": "nf_conntrack_icmp_timeout", "icmpv6-timeout": "nf_conntrack_icmpv6_timeout", "generic-timeout": "nf_conntrack_generic_timeout",
	"offload-tcp-timeout": "nf_flowtable_tcp_timeout", "offload-udp-timeout": "nf_flowtable_udp_timeout",
	"ignore-invalid-rst": "nf_conntrack_tcp_ignore_invalid_rst", "tcp-max-retrans": "nf_conntrack_tcp_max_retrans",
	"gre-timeout": "nf_conntrack_gre_timeout", "gre-stream-timeout": "nf_conntrack_gre_timeout_stream",
	"sctp-closed-timeout": "nf_conntrack_sctp_timeout_closed", "sctp-cookie-wait-timeout": "nf_conntrack_sctp_timeout_cookie_wait",
	"sctp-cookie-echoed-timeout": "nf_conntrack_sctp_timeout_cookie_echoed", "sctp-established-timeout": "nf_conntrack_sctp_timeout_established",
	"sctp-shutdown-sent-timeout": "nf_conntrack_sctp_timeout_shutdown_sent", "sctp-shutdown-recd-timeout": "nf_conntrack_sctp_timeout_shutdown_recd",
	"sctp-shutdown-ack-sent-timeout": "nf_conntrack_sctp_timeout_shutdown_ack_sent", "sctp-heartbeat-sent-timeout": "nf_conntrack_sctp_timeout_heartbeat_sent",
	"frag6-high-thresh": "nf_conntrack_frag6_high_thresh", "frag6-low-thresh": "nf_conntrack_frag6_low_thresh", "frag6-timeout": "nf_conntrack_frag6_timeout",
}

// CTDesired is each sysctl's wanted value.
type CTDesired map[string]string

// CTActual is what the kernel has for each. A key with no file isn't here.
type CTActual map[string]string

// Name implements recon.Subsystem.
func (s *Conntrack) Name() string { return "conntrack-settings" }

// DependsOn implements recon.Subsystem.
func (s *Conntrack) DependsOn() []string { return []string{"firewall"} }

// Desired implements recon.Subsystem. Every field is written, set or not: an unset one as the
// catalogue's default, or for max-entries, buckets and expect-max, which have none there, by their
// rules from RAM, so a setting removed takes the kernel back to the default rather than leaving it as
// the setting had it (A-822). An unset field this namespace can't write is left to the kernel, as a
// box in a test namespace shares the host's.
func (s *Conntrack) Desired(e *schema.Effective) (recon.State, error) {
	row := fwschema.Singleton(e.Config, fwschema.CTPath)
	out := CTDesired{}
	s.mu.Lock()
	maxDefault, ram, writable := s.maxDefault, s.ram, s.writable
	s.mu.Unlock()
	maxEntries := maxDefault
	if v := row.Get("max-entries"); !v.IsZero() {
		maxEntries = uint64(v.Int())
	}
	for field, key := range ctKeys {
		set := !row.Get(field).IsZero()
		if !set && !writable[key] {
			continue
		}
		v := fwschema.Get(&fwschema.Conntrack, row, field)
		if v.IsZero() {
			// No default in the catalogue: the rules from RAM
			if n := ctRuleDefault(field, maxEntries, ram); n > 0 {
				out[key] = strconv.FormatInt(n, 10)
			}
			continue
		}
		switch field {
		case "acct", "timestamp", "checksum", "loose-tcp-tracking", "liberal-tcp-tracking", "ignore-invalid-rst":
			if v.Bool() {
				out[key] = "1"
			} else {
				out[key] = "0"
			}
		case "events":
			out[key] = map[string]string{"no": "0", "yes": "1", "auto": "2"}[v.Str()]
		case "log-invalid":
			if v.Str() == "none" {
				out[key] = "0"
			} else {
				out[key] = v.Str()
			}
		case "buckets":
			out[key] = strconv.FormatInt(kernelBuckets(v.Int()), 10)
		default:
			out[key] = strconv.FormatInt(v.Int(), 10)
		}
	}
	return out, nil
}

// The bounds of buckets, its type's range.
const (
	minBuckets = 1024
	maxBuckets = 1 << 20
)

// ctRuleDefault is an unset field's value where the catalogue has no default, 0 for none (A-822):
//   - max-entries: RAM / 16 KiB (memoryRule), known only where it can be written.
//   - buckets: max-entries as it is, set or by its rule, within buckets' range, as the kernel's
//     own sizing has one bucket an entry (two hash entries a connection, so chains of about two);
//     so W-FW-21's ratio holds for the defaults too.
//   - expect-max: what the kernel makes at boot, 4 for every 256 buckets of its boot table and at
//     least 4 (nf_ct_expect_max = max(1, buckets/256) * 4), from RAM by the kernel's own rule,
//     which changing buckets later doesn't move: 4,096 above 4 GiB.
func ctRuleDefault(field string, maxEntries, ram uint64) int64 {
	switch field {
	case "max-entries":
		return int64(maxEntries)
	case "buckets":
		if maxEntries == 0 {
			return 0
		}
		return kernelBuckets(int64(min(max(maxEntries, minBuckets), maxBuckets)))
	case "expect-max":
		if ram == 0 {
			return 0
		}
		return max(1, kernelBootBuckets(ram)/256) * 4
	}
	return 0
}

// kernelBootBuckets is the table the kernel makes at boot with no hashsize given
// (nf_conntrack_init_start): RAM / 16 KiB of 8-byte bucket heads, 262,144 above 4 GiB on a 64-bit
// kernel and 65,536 above 1 GiB, and at least 1,024.
func kernelBootBuckets(ram uint64) int64 {
	n := int64(ram / 16384 / 8)
	switch {
	case ram > 4<<30:
		n = 262144
	case ram > 1<<30:
		n = 65536
	}
	return max(n, 1024)
}

// kernelBuckets is the table size the kernel makes for n buckets: a whole number of pages of bucket
// heads (nf_ct_alloc_hashtable), 512 on a box with 4 KiB pages, so 1,000,000 becomes 1,000,448.
// Wanting n itself read the kernel's size back as drift, and putting it back at each reconcile
// rehashed the whole table every 30 seconds (A-772).
func kernelBuckets(n int64) int64 {
	per := int64(os.Getpagesize() / 8)
	if per <= 0 {
		return n
	}
	return (n + per - 1) / per * per
}

func readSysctl(key string) (string, error) {
	b, err := os.ReadFile(filepath.Join(ctProc, key))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// Actual implements recon.Subsystem.
func (s *Conntrack) Actual(context.Context) (recon.State, error) {
	out := CTActual{}
	for _, key := range ctKeys {
		if v, err := readSysctl(key); err == nil {
			out[key] = v
		}
	}
	return out, nil
}

// Plan implements recon.Subsystem.
func (s *Conntrack) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(CTDesired)
	a, _ := actual.(CTActual)
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ops []recon.Op
	for _, k := range keys {
		if got, ok := a[k]; !ok || got != d[k] {
			ops = append(ops, recon.Op{Kind: "update", Object: k, Detail: d[k], Impact: schema.Live, Data: d[k]})
		}
	}
	return ops
}

// Check implements recon.Subsystem.
func (s *Conntrack) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Conntrack) Apply(_ context.Context, ops []recon.Op) error {
	var errs []error
	var again []recon.Op
	write := func(o recon.Op) error {
		return os.WriteFile(filepath.Join(ctProc, o.Object), []byte(o.Data.(string)), 0o644)
	}
	for _, o := range ops {
		err := write(o)
		if err == nil {
			continue
		}
		// nf_flowtable's sysctls don't exist until a flowtable is loaded. The setting is kept, and
		// applies when one is.
		if errors.Is(err, fs.ErrNotExist) && strings.HasPrefix(o.Object, "nf_flowtable") {
			continue
		}
		again = append(again, o)
	}
	// A bound one sysctl holds for another, as frag6's low threshold is for its high one, can refuse a
	// value until the other is written: those go again, once, after the rest
	for _, o := range again {
		if err := write(o); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", o.Object, err))
		}
	}
	return errors.Join(errs...)
}

// Verify implements recon.Subsystem.
func (s *Conntrack) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d := desired.(CTDesired)
	var out []recon.Drift
	for k, want := range d {
		got, err := readSysctl(k)
		if err != nil {
			if !strings.HasPrefix(k, "nf_flowtable") {
				out = append(out, recon.Drift{Object: k, Want: want, Got: "missing"})
			}
			continue
		}
		if got != want {
			out = append(out, recon.Drift{Object: k, Want: want, Got: got})
		}
	}
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Conntrack) StatusPaths() []string { return []string{fwschema.CTPath} }

// Status implements recon.StatusSource.
func (s *Conntrack) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	count := sysctlInt("nf_conntrack_count")
	maxE := sysctlInt("nf_conntrack_max")
	pct := int64(0)
	if maxE > 0 {
		pct = count * 100 / maxE
	}
	out := map[string]any{"total-entries": count, "usage-percent": pct}
	// A counter that could not be read is left out, never 0.
	if stats := readConntrackStats(); len(stats) > 0 {
		for _, f := range []string{"found", "invalid", "insert", "insert-failed", "drop", "early-drop", "error", "search-restart"} {
			out["stats-"+f] = stats[f]
		}
	}
	if n, ok := expectCount(); ok {
		out["expect-count"] = n
	}
	out["expect-max"] = sysctlInt("nf_conntrack_expect_max")
	out["helper-parameters"] = helperParamStatus(row.Effective().Config)
	return out, nil
}

// readConntrackStats is conntrack's per-CPU counters, summed, as `conntrack -S` has them: from
// ctnetlink, and from /proc only where that fails. The image's kernel has no
// /proc/net/stat/nf_conntrack (CONFIG_NF_CONNTRACK_PROCFS is off), so reading only that, every
// stats- field read 0 and the conntrack-early-drop alarm could never be raised (A-818). Tests
// replace it.
var readConntrackStats = func() map[string]uint64 {
	if out, err := netlinkConntrackStats(); err == nil {
		return out
	}
	return procConntrackStats()
}

// procConntrackStats reads /proc/net/stat/nf_conntrack, one line per CPU, in hexadecimal, summed.
func procConntrackStats() map[string]uint64 {
	out := map[string]uint64{}
	b, err := os.ReadFile("/proc/net/stat/nf_conntrack")
	if err != nil {
		return out
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 2 {
		return out
	}
	cols := strings.Fields(lines[0])
	for _, l := range lines[1:] {
		for i, f := range strings.Fields(l) {
			if i >= len(cols) {
				break
			}
			n, err := strconv.ParseUint(f, 16, 64)
			if err == nil {
				out[strings.ReplaceAll(cols[i], "_", "-")] += n
			}
		}
	}
	return out
}
