// Package ipgolden holds the IPv4/IPv6 split's main correctness proof (A-5226, A-5228, T-IPSPLIT-GOLDEN): a corpus
// of configs written at schema version 6, before /ip and /ipv6 were split, and what every subsystem wanted from
// each of them, recorded on the build before the split. A build after the split reads each config through its
// migrations and must want exactly the same: the same sysctls, the same nft ruleset, the same addresses,
// neighbours and routes, the same DHCP, router advertisement and BIRD configs. The expected results come from the
// old build, never from the code under test.
package ipgolden

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	birdrecon "flintwall.org/flintwall/internal/recon/bird"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/recon/dns"
	"flintwall.org/flintwall/internal/recon/fw"
	haRecon "flintwall.org/flintwall/internal/recon/ha"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/recon/ra"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// record writes the goldens. It is refused unless the build is the one before the split (schema version 6), so
// the goldens can never be made again from the code they check.
var record = flag.Bool("record", false, "write the goldens (only on the build before the split)")

const recordVersion = 6

type secrets struct{}

func (secrets) Get(ref string) ([]byte, error) { return []byte("2001:db8::5ec:2e7"), nil }

// subsystems are every subsystem whose wants the split could change, built on dir with no daemons.
func subsystems(t *testing.T, dir string) []recon.Subsystem {
	t.Helper()
	set, err := netdev.New(netdev.Options{Root: filepath.Join(dir, "netdev"), IprouteDir: filepath.Join(dir, "iproute2")})
	if err != nil {
		t.Fatal(err)
	}
	k := set.Kernel
	k.IgnoreLiveDefaults()
	f, err := fw.New(fw.Options{Root: filepath.Join(dir, "fw"), Nft: "nft-not-run", DBDir: filepath.Join(dir, "ipdb"),
		Return: func(e *schema.Effective) []nft.ReturnPin {
			var out []nft.ReturnPin
			for _, r := range k.ReturnSpecs(e) {
				owns := append(append(slices.Clone(r.Sources), r.Delegated...), r.Translated...)
				out = append(out, nft.ReturnPin{Iface: r.Iface, Slot: r.Slot, Route: r.Mark, Owns: owns})
			}
			return out
		}})
	if err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(dir, "run")
	srv, err := dhcpd.New(dhcpd.Options{Paths: kea.Paths{HooksDir: "/usr/lib/kea/hooks", RunDir: run, DataDir: filepath.Join(dir, "kea"),
		LegalDir: filepath.Join(dir, "legal"), HookScript4: filepath.Join(run, "lease-hook4"), HookScript6: filepath.Join(run, "lease-hook6")},
		Kea4: "kea-dhcp4", Kea6: "kea-dhcp6", LFC: "kea-lfc", User: "kea", Hook: "/usr/libexec/flintwall/flintwall-kea-hook",
		HookSocket: filepath.Join(dir, "kea-hook.sock"), StateDir: filepath.Join(dir, "keastate")})
	if err != nil {
		t.Fatal(err)
	}
	radvd, err := ra.New(nil, ra.Options{Root: filepath.Join(dir, "ra"), RunDir: filepath.Join(dir, "rarun"), Radvd: "radvd", User: "radvd",
		// No IPv6 default route, whatever the machine running this has: the goldens were recorded without one.
		Default6: func(uint32) (bool, string) { return false, "none" }})
	if err != nil {
		t.Fatal(err)
	}
	bird := birdrecon.New(birdrecon.Options{Dir: filepath.Join(dir, "bird"), RunDir: filepath.Join(dir, "birdrun"), Bird: "bird", User: "bird", Secrets: secrets{},
		AutoSource: netdev.RouteSource})
	ha := haRecon.New(haRecon.Options{Dir: filepath.Join(dir, "ha"), RunDir: filepath.Join(dir, "harun"), Keepalived: "keepalived", Conntrackd: "conntrackd"})
	resolver := dns.New(dns.Options{Paths: dns.Paths{Dir: filepath.Join(dir, "dns")}, Unbound: "unbound", Control: "unbound-control", Checkconf: "unbound-checkconf"})
	return append(append([]recon.Subsystem(nil), set.Subsystems...), f, srv, radvd, bird, ha, resolver)
}

// ids gives every owner its numbers as the allocator would on a fresh box: sorted, from each pool's first.
func ids(reg *schema.Registry, c *schema.Config, subs []recon.Subsystem) map[schema.PoolName]map[string]uint32 {
	need := map[schema.PoolName][]string{}
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		for _, pool := range o.Allocate {
			for _, r := range c.Rows(path) {
				need[pool] = append(need[pool], r.ID)
			}
		}
		for pool, field := range o.AllocateBy {
			for _, r := range c.Rows(path) {
				if v := r.Get(field).Str(); v != "" {
					need[pool] = append(need[pool], schema.NamedOwner(v))
				}
			}
		}
	}
	for _, s := range subs {
		if n, ok := s.(recon.IDNeeder); ok {
			for pool, owners := range n.IDsNeeded(c) {
				need[pool] = append(need[pool], owners...)
			}
		}
	}
	out := map[schema.PoolName]map[string]uint32{}
	for pool := range schema.Pools {
		out[pool] = map[string]uint32{}
	}
	for pool, owners := range need {
		sort.Strings(owners)
		m := out[pool]
		next := schema.Pools[pool].Min
		for _, o := range owners {
			if _, ok := m[o]; ok {
				continue
			}
			m[o] = next
			next++
		}
	}
	return out
}

// dump is a state as text: JSON of its exported values, maps in key order, bytes and text written as lines,
// the temporary directory as $DIR and a time as TIME (a time is when the state was made, not what it wants).
// statusOnly are fields added since the goldens were recorded that only a status view reads, never what a
// subsystem plans, applies or verifies, so they are not part of what a build wants: RouteSpec.HopRows, the row
// each merged hop came from (A-5390). A field that plans or applies must never be listed here.
var statusOnly = map[string]bool{"HopRows": true}

// newZero are fields RouteSpec has gained since the goldens were recorded: AnyCheck (A-5483), the check mode
// a blackhole, unreachable or prohibit route follows its checks with. A route of before it has no checks, so it
// comes to the zero value; the dump leaves the field out only at that value, so a route that comes to any
// other value still differs from its golden.
var newZero = map[string]bool{"AnyCheck": true}

// emptyWorld is the firewall's Desired.World (A-5530) for a box whose build read no interfaces: the digest of
// nothing. The field came after the goldens; it says which kernel interfaces the build read, so the firewall can
// tell an op that follows a new build from drift, and is not something the build asks the kernel for. The corpus
// is built with no kernel to read, so it comes to this value, and the dump leaves the field out only at it: a
// build that read any interface still differs from its golden (A-5570).
var emptyWorld = func() string { h := sha256.Sum256(nil); return hex.EncodeToString(h[:]) }()

// excusedAt says a struct's field is left out of the dump at the one value a build of before it comes to.
func excusedAt(t reflect.Type, f reflect.StructField, v reflect.Value) bool {
	switch {
	case t.Name() == "RouteSpec" && newZero[f.Name]:
		return v.IsZero() // a field added since, at the value a config of before it comes to (A-5495)
	case t == reflect.TypeOf(fw.Desired{}) && f.Name == "World":
		return v.String() == emptyWorld // A-5570
	case t == reflect.TypeOf(netdev.SysctlDesired{}) && f.Name == "PPP":
		return v.Len() == 0 // the PPP interfaces' settings came after the goldens; a config of before has none (A-5753)
	}
	return false
}

// provesKeyRenamed are the deliberate differences in what the routes want, each pinned to the exact old and new
// value: a check's remembered-state key was a bare hash of what a probe proves, and since A-5340 it is that hash
// of the probe apart from its targets, then "@" and the targets, so an edit of the targets can keep the state of
// the targets that stay. The old key is mapped to the one new key the dual corpus's check must come to, so a key
// that came out as anything else, or for another check, still differs.
var provesKeyRenamed = map[string]string{
	`"01J0000000000000000000C001": "3204d4b1aab9f806bc7f4697"`: `"01J0000000000000000000C001": "4a0141c4ca197d03819f1cf9@198.51.100.1"`,
	`"01J0000000000000000000C002": "7180481d1084b59348f1bba9"`: `"01J0000000000000000000C002": "167f8f9f894c1d221b4bd5dd@current-router"`,
}

func dump(st recon.State, dir string) string {
	b, err := json.MarshalIndent(plain(reflect.ValueOf(st), dir, 0), "", " ")
	if err != nil {
		return "unprintable: " + err.Error() + "\n"
	}
	return string(b) + "\n"
}

func plain(v reflect.Value, dir string, depth int) any {
	if depth > 40 || !v.IsValid() {
		return nil
	}
	if v.Type() == reflect.TypeOf(time.Time{}) {
		return "TIME"
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return plain(v.Elem(), dir, depth+1)
	case reflect.Struct:
		out := map[string]any{}
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if f.IsExported() && excusedAt(v.Type(), f, v.Field(i)) {
				continue
			}
			if f.IsExported() && !statusOnly[f.Name] {
				out[f.Name] = plain(v.Field(i), dir, depth+1)
			}
		}
		return out
	case reflect.Map:
		out := map[string]any{}
		for _, k := range v.MapKeys() {
			out[fmt.Sprint(plain(k, dir, depth+1))] = plain(v.MapIndex(k), dir, depth+1)
		}
		return out
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return text(string(v.Bytes()), dir)
		}
		out := make([]any, v.Len())
		for i := range out {
			out[i] = plain(v.Index(i), dir, depth+1)
		}
		return out
	case reflect.String:
		return text(v.String(), dir)
	case reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return nil
	}
	return v.Interface()
}

// text is a string with the temporary directory taken out, as lines when it has more than one.
func text(s, dir string) any {
	for _, d := range []string{strings.ReplaceAll(dir, `\`, `\\`), dir, filepath.ToSlash(dir)} {
		s = strings.ReplaceAll(s, d, "$DIR")
	}
	if strings.Contains(s, "$DIR") {
		// A path below it is joined with this system's separator, written escaped in JSON: one form on any
		// system, so the goldens are the same on Windows and Linux.
		s = strings.ReplaceAll(strings.ReplaceAll(s, `\\`, `/`), `\`, `/`)
	}
	if strings.Contains(s, "\n") {
		return strings.Split(s, "\n")
	}
	return s
}

// wants is what each subsystem wants for a corpus config, by subsystem name.
func wants(t *testing.T, data []byte) map[string]string {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cfg, problems, err := schema.DecodeConfig(reg, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("decoding: %v", p)
	}
	for _, p := range schema.ValidateConfig(reg, cfg, nil, "test") {
		if p.Severity == schema.SevError {
			t.Errorf("the corpus config is refused: %v %v %v %v", p.Path, p.Field, p.Code, p.Message)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	dir := t.TempDir()
	subs := subsystems(t, dir)
	e := &schema.Effective{Registry: reg, Config: cfg, IDs: ids(reg, cfg, subs)}
	out := map[string]string{"ids": dump(e.IDs, dir)}
	for _, s := range subs {
		st, err := s.Desired(e)
		if err != nil {
			out[s.Name()] = "error: " + err.Error() + "\n"
			continue
		}
		out[s.Name()] = dump(st, dir)
	}
	return out
}

func corpus(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "corpus", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no corpus: %v", err)
	}
	return files
}

// TestSplitWantsWhatTheOldBuildWanted is T-IPSPLIT-GOLDEN.
func TestSplitWantsWhatTheOldBuildWanted(t *testing.T) {
	if *record && schema.Version != recordVersion {
		t.Fatalf("the goldens are recorded on the build before the split (schema version %d), not on this one (%d)", recordVersion, schema.Version)
	}
	for _, file := range corpus(t) {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			got := wants(t, data)
			gdir := filepath.Join("testdata", "golden", name)
			if *record {
				if err := os.MkdirAll(gdir, 0o755); err != nil {
					t.Fatal(err)
				}
				for sub, text := range got {
					if err := os.WriteFile(filepath.Join(gdir, sub+".txt"), []byte(text), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			compare(t, gdir, got)
		})
	}
}

func compare(t *testing.T, gdir string, got map[string]string) {
	t.Helper()
	for _, d := range differences(t, gdir, got) {
		t.Error(d)
	}
}

// differences is each way got differs from the goldens in gdir.
func differences(t *testing.T, gdir string, got map[string]string) []string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(gdir, "*.txt"))
	if len(files) == 0 {
		t.Fatalf("no goldens in %s", gdir)
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range files {
		sub := strings.TrimSuffix(filepath.Base(f), ".txt")
		seen[sub] = true
		want, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		g, ok := got[sub]
		if !ok {
			out = append(out, sub+": no subsystem of that name wants anything now")
			continue
		}
		g, bad := normalise(g)
		for _, b := range bad {
			out = append(out, sub+": "+b)
		}
		wantText := strings.ReplaceAll(string(want), "\r\n", "\n")
		for old, now := range provesKeyRenamed {
			wantText = strings.ReplaceAll(wantText, old, now)
		}
		w := commas(wantText)
		if g != w {
			out = append(out, fmt.Sprintf("%s wants something else than the build before the split:\n%s", sub, firstDiff(w, g)))
		}
	}
	for sub := range got {
		if !seen[sub] {
			out = append(out, sub+": a subsystem with no golden")
		}
	}
	return out
}

// The control for T-IPSPLIT-GOLDEN: a migration that copies one field wrongly is caught. domain is made an
// IPv4-only field for the length of the test, so IPv6 rows lose theirs, and the dual corpus, whose LAN has a
// domain that DHCPv6 and router advertisements take, must then differ from its goldens; so must a route move that
// drops a field it should keep; a new IPv6 knob with
// another value than the kernel's default must be refused too.
func TestGoldenCatchesAWrongCopy(t *testing.T) {
	if schema.Version == recordVersion {
		t.Skip("the build the goldens are recorded on has no migration to get wrong")
	}
	data, err := os.ReadFile(filepath.Join("testdata", "corpus", "dual.json"))
	if err != nil {
		t.Fatal(err)
	}
	gdir := filepath.Join("testdata", "golden", "dual")
	if d := differences(t, gdir, wants(t, data)); len(d) != 0 {
		t.Fatalf("the corpus differs before anything is planted, so the control proves nothing: %v", d)
	}
	right := schema.V7SettingsIfMap["domain"]
	delete(schema.V7SettingsIfMap, "domain") // an unlisted field stays IPv4's alone
	d := differences(t, gdir, wants(t, data))
	schema.V7SettingsIfMap["domain"] = right
	if len(d) == 0 {
		t.Error("a migration that leaves IPv6 without the interface's domain wants what the old build wanted: the goldens can't catch a wrong copy")
	}
	// Schema version 8's route move (T-IPSPLIT-ROUTES): a move that drops a field both families have, here an IPv4
	// route's distance, makes the dual corpus's two defaults one ECMP route, and must differ too.
	rightV6 := schema.V8Route6Only
	schema.V8Route6Only = append(slices.Clone(rightV6), "distance")
	d = differences(t, gdir, wants(t, data))
	schema.V8Route6Only = rightV6
	if len(d) == 0 {
		t.Error("a route move that drops an IPv4 route's distance wants what the old build wanted: the goldens can't catch a wrong route move")
	}
	if _, bad := normalise(`  "ipv6/auto_flowlabels": "2",`); len(bad) != 1 {
		t.Errorf("a new knob with another value than the kernel's default was let through")
	}
}

// added are the sysctls the split writes that the old build didn't: IPv6's own knobs, which the mixed table
// never had (A-5270), each with the kernel's default that a config of before the split must come to. normalise
// takes them out of a want, and says so if one has another value: a new knob must change nothing on upgrade.
var added = map[string]string{
	"ipv6/icmp/echo_ignore_all":       "0",
	"ipv6/icmp/echo_ignore_multicast": "0",
	"ipv6/icmp/echo_ignore_anycast":   "0",
	"ipv6/icmp/ratemask":              "0-1,3-127",
	"ipv6/ip6frag_high_thresh":        "4194304",
	"ipv6/ip6frag_time":               "60",
	"ipv6/auto_flowlabels":            "1",
	"ipv6/flowlabel_consistency":      "1",
	"ipv6/flowlabel_state_ranges":     "0",
	"ipv6/flowlabel_reflect":          "0",
	"ipv6/max_dst_opts_number":        "8",
	"ipv6/max_hbh_opts_number":        "8",
	"ipv6/max_dst_opts_length":        "2147483647",
	"ipv6/max_hbh_length":             "2147483647",
}

// addedLine is a dumped map entry: "key": "value".
var addedLine = regexp.MustCompile(`^\s*"([^"]+)": "([^"]*)",?$`)

// normalise takes out of a want what the split adds on purpose (added), and the commas a taken-out last entry
// leaves wrong. Nothing is taken out that the old build wanted.
func normalise(s string) (string, []string) {
	var out, bad []string
	for _, line := range strings.Split(s, "\n") {
		if m := addedLine.FindStringSubmatch(line); m != nil {
			key := strings.TrimPrefix(m[1], "/proc/sys/net/")
			key = strings.Replace(key, "/default/", "/%s/", 1)
			if def, ok := added[key]; ok {
				if m[2] != def {
					bad = append(bad, fmt.Sprintf("%s is %q, not the kernel's %q", m[1], m[2], def))
				}
				continue
			}
		}
		out = append(out, line)
	}
	return commas(strings.Join(out, "\n")), bad
}

// commas drops each line's trailing comma, so a map whose last entry was taken out reads the same.
func commas(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, ",")
	}
	return strings.Join(lines, "\n")
}

// firstDiff shows the first lines that differ, with a little context.
func firstDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			var buf bytes.Buffer
			from := max(0, i-3)
			for j := from; j < i; j++ {
				fmt.Fprintf(&buf, "  %s\n", w[j])
			}
			fmt.Fprintf(&buf, "- %s\n+ %s\n", a, b)
			return buf.String()
		}
	}
	return "(same)"
}

// The control for the deliberate difference in provesKeyRenamed: it excuses one exact key, so a check whose key
// came out with another target, or none, is still caught, and the excused key is really in the want.
func TestRenamedProvesKeyIsPinned(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "corpus", "dual.json"))
	if err != nil {
		t.Fatal(err)
	}
	gdir := filepath.Join("testdata", "golden", "dual")
	got := wants(t, data)
	if d := differences(t, gdir, got); len(d) != 0 {
		t.Fatalf("the corpus differs before anything is planted: %v", d)
	}
	for old, now := range provesKeyRenamed {
		if !strings.Contains(got["routes"], strings.Trim(strings.SplitN(now, ": ", 2)[1], `"`)) {
			t.Fatalf("the build no longer wants %s (was %s)", now, old)
		}
	}
	bad := maps(got)
	bad["routes"] = strings.ReplaceAll(bad["routes"], "@198.51.100.1", "@198.51.100.9")
	if d := differences(t, gdir, bad); len(d) == 0 {
		t.Error("a check key with another target was let through")
	}
}

func maps(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// The control for newZero: a route that comes to AnyCheck true, which a config of before the field cannot, is
// dumped and still differs from its golden, and the zero value is the only one left out.
func TestNewRouteFieldIsExcusedOnlyAtZero(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "corpus", "dual.json"))
	if err != nil {
		t.Fatal(err)
	}
	gdir := filepath.Join("testdata", "golden", "dual")
	got := wants(t, data)
	if d := differences(t, gdir, got); len(d) != 0 {
		t.Fatalf("the corpus differs before anything is planted: %v", d)
	}
	st := netdev.RoutesDesired{Routes: []netdev.RouteSpec{{AnyCheck: true}}}
	if !strings.Contains(dump(st, t.TempDir()), `"AnyCheck": true`) {
		t.Fatal("a route with AnyCheck true is not dumped: the field is hidden at every value")
	}
	if strings.Contains(dump(netdev.RoutesDesired{Routes: []netdev.RouteSpec{{}}}, t.TempDir()), "AnyCheck") {
		t.Error("the zero value is dumped: it would differ from every golden")
	}
}

// The control for the PPP excuse: a build that wants a PPP interface's sysctls is dumped and still differs from its
// golden, and only the empty map is left out.
func TestSysctlPPPIsExcusedOnlyWhenEmpty(t *testing.T) {
	want := netdev.SysctlDesired{PPP: map[string]bool{"wan0": true}}
	if !strings.Contains(dump(want, t.TempDir()), `"PPP"`) {
		t.Fatal("a build with a PPP entry is not dumped: the field is hidden at every value")
	}
	if strings.Contains(dump(netdev.SysctlDesired{PPP: map[string]bool{}}, t.TempDir()), "PPP") {
		t.Error("an empty PPP map is dumped: it would differ from every golden")
	}
}

// The control for emptyWorld (A-5570): a firewall build that read an interface is dumped with its World and still
// differs from its golden, and only the digest of no interfaces is left out.
func TestFirewallWorldIsExcusedOnlyWhenNothingWasRead(t *testing.T) {
	read := &fw.Desired{World: "a build that read an interface"}
	if !strings.Contains(dump(read, t.TempDir()), `"World": "a build that read an interface"`) {
		t.Fatal("a build's World is not dumped: the field is hidden at every value")
	}
	if strings.Contains(dump(&fw.Desired{World: emptyWorld}, t.TempDir()), "World") {
		t.Error("the digest of no interfaces is dumped: it would differ from every golden")
	}
	// Any other struct's field named World is not excused.
	type other struct{ World string }
	if !strings.Contains(dump(other{World: emptyWorld}, t.TempDir()), "World") {
		t.Error("a World field of another type is left out")
	}
}
