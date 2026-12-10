package fw

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/testbox/reftopo"
)

// matrixRig is the firewall part of the reference topology (internal/testbox/reftopo): its 20 zones with
// INTERNET a WAN zone (so its pairs have a source limit and rate), its aliases, service, rules and policies,
// over a stand-in nft that answers counters (a different count for each pair's counter) and a set listing
// for each set the running table declares, some with entries, and ENOENT for any other, as nft does. perCall
// is what each nft run costs, a process start on the box. change alters one rule (the golden's control).
func matrixRig(t testing.TB, perCall time.Duration, change string) (*Firewall, *schema.Effective, *nftLog) {
	t.Helper()
	var zones []map[string]any
	for _, z := range reftopo.Zones {
		row := map[string]any{"name": z.Zone, "interfaces": []string{z.Dev}, "color": z.Colour}
		switch z.Zone {
		case "MGMT":
			row["management"] = []string{"ssh"}
			row["management-src-alias"] = "admins"
		case "DMZ":
			row["interfaces"] = []string{z.Dev, "lo1"}
		case "INTERNET":
			row["role"] = "wan"
		case "VPN":
			row["role"] = "vpn"
		}
		zones = append(zones, row)
	}
	rule := func(name, from, to string, rest map[string]any) map[string]any {
		r := map[string]any{"name": name, "from": from, "to": to}
		for k, v := range rest {
			r[k] = v
		}
		return r
	}
	tcp := func(ports ...string) map[string]any {
		return map[string]any{"protocol": []string{"tcp"}, "dst-port": ports}
	}
	rules := []map[string]any{
		rule("trust-out", "TRUST", "INTERNET", map[string]any{"action": "accept"}),
		rule("trust-servers", "TRUST", "SERVERS", tcp("22", "443")),
		rule("trust-print", "TRUST", "PRINTERS", map[string]any{"dst-service": []string{"printing"}}),
	}
	for _, z := range []string{"TRUST", "SERVERS", "IOT", "DMZ", "GUEST"} {
		rules = append(rules, rule("mgmt-"+strings.ToLower(z), "MGMT", z, tcp("22")))
	}
	rules = append(rules,
		rule("iot-out", "IOT", "INTERNET", tcp("443")),
		rule("guest-out", "GUEST", "INTERNET", tcp("80", "443")),
		rule("kids-out", "KIDS", "INTERNET", tcp("80", "443")),
		rule("servers-out", "SERVERS", "INTERNET", tcp("443")),
		rule("backup-nas", "BACKUP", "SERVERS", map[string]any{"protocol": []string{"tcp"}, "dst-port": []string{"22"}, "dst-alias": "nas"}),
		rule("voip-out", "VOIP", "INTERNET", map[string]any{"protocol": []string{"udp"}, "dst-port": []string{"5060"}}),
		rule("cameras-nvr", "CAMERAS", "NVR", tcp("554")),
		rule("nvr-out", "NVR", "INTERNET", tcp("443")),
		rule("dmz-in", "INTERNET", "DMZ", tcp("443")),
		rule("dmz-dns", "DMZ", "INTERNET", map[string]any{"protocol": []string{"udp"}, "dst-port": []string{"53"}}),
		rule("clients-vpn", "VPNCLIENT", "VPN", map[string]any{"action": "accept"}),
		rule("site-trust", "SITE", "TRUST", tcp("443")),
		rule("road-servers", "ROAD", "SERVERS", tcp("22")),
		rule("admin-ping", "MGMT", "self", map[string]any{"protocol": []string{"icmp"}, "src-alias": "admins"}),
	)
	policies := []map[string]any{
		{"from": "LAB", "to": "INTERNET", "default-action": "accept"},
		{"from": "LAB", "to": "TRUST", "default-action": "reject", "log-default-per-source": "10/minute"},
	}
	for _, p := range []string{"PUBLIC", "PUBLIC2"} {
		policies = append(policies,
			map[string]any{"from": "INTERNET", "to": p, "tracking": "stateless"},
			map[string]any{"from": p, "to": "INTERNET", "tracking": "stateless"})
		rules = append(rules,
			rule("in-"+strings.ToLower(p), "INTERNET", p, tcp("443")),
			rule("back-"+strings.ToLower(p), p, "INTERNET", map[string]any{"protocol": []string{"tcp"}, "src-port": []string{"443"}}))
	}
	// An any rule, which is in every pair to INTERNET, and one with an address, an exception.
	rules = append(rules,
		rule("any-dns", "any", "INTERNET", map[string]any{"protocol": []string{"udp"}, "dst-port": []string{"53"}, "action": "accept"}),
		rule("trust-host", "TRUST", "DMZ", map[string]any{"dst-address": []string{"192.0.2.66", "2001:db8:14::66"}, "action": "accept"}),
	)
	switch change {
	case "":
	case "rule":
		// The control: trust-servers goes to DMZ instead, which moves a count from one pair to another.
		rules[1]["to"] = "DMZ"
	default:
		t.Fatalf("no change %q", change)
	}
	e := effectiveOf(t, map[string][]map[string]any{
		fwschema.ZonePath:    zones,
		fwschema.AliasPath:   {{"name": "admins", "type": "network", "entries": []string{"192.0.2.16/28", "2001:db8:11::/64"}}, {"name": "nas", "type": "host", "entries": []string{"192.0.2.34", "2001:db8:12::34"}}},
		fwschema.ServicePath: {{"name": "printing", "protocol": []string{"tcp"}, "dst-port": []string{"9100", "631"}}},
		fwschema.RulePath:    rules,
		fwschema.PolicyPath:  policies,
	})
	e.Running = true
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	f.SetEnv(&recon.ActionEnv{Running: func() *schema.Effective { return e }})
	d, err := f.Compile(e)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.last = d
	f.mu.Unlock()
	declared := map[string]bool{}
	for _, s := range d.Out.Sets {
		declared[s.Name] = true
	}
	log := &nftLog{}
	f.fakeNft = func(_ string, args []string) (string, error) {
		log.add(strings.Join(args, " "))
		time.Sleep(perCall)
		if len(args) > 2 && args[2] == "counters" {
			var items []map[string]any
			for i, c := range d.Out.Counters {
				items = append(items, map[string]any{"counter": map[string]any{"name": c, "packets": 10 + i, "bytes": 1000 + 7*i}})
			}
			b, _ := json.Marshal(map[string]any{"nftables": items})
			return string(b), nil
		}
		if slices.Equal(args, []string{"-j", "-t", "list", "sets", "table", nft.Family, nft.Table}) {
			var items []any
			for _, s := range d.Out.Sets {
				items = append(items, map[string]any{"set": map[string]any{"family": nft.Family, "name": s.Name, "table": nft.Table}})
			}
			b, _ := json.Marshal(map[string]any{"nftables": items})
			return string(b), nil
		}
		if len(args) > 5 && args[1] == "list" && args[2] == "set" {
			name := args[5]
			if !declared[name] {
				return "", fmt.Errorf("nft -j list set inet flintwall %s: Error: No such file or directory", name)
			}
			// Each declared set holds as many entries as its name is long, mod 4: some none, some a few.
			var elem []any
			for i := 0; i < len(name)%4; i++ {
				if strings.HasSuffix(name, "_v6") {
					elem = append(elem, map[string]any{"elem": map[string]any{"val": fmt.Sprintf("2001:db8:99::%x", i+1), "expires": 30, "counter": map[string]any{"packets": i + 1}}})
				} else {
					elem = append(elem, map[string]any{"elem": map[string]any{"val": fmt.Sprintf("198.51.100.%d", i+10), "expires": 30, "counter": map[string]any{"packets": i + 1}}})
				}
			}
			b, _ := json.Marshal(map[string]any{"nftables": []any{map[string]any{"set": map[string]any{"name": name, "elem": elem}}}})
			return string(b), nil
		}
		return `{"nftables":[]}`, nil
	}
	return f, e, log
}

type nftLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *nftLog) add(c string) {
	l.mu.Lock()
	l.calls = append(l.calls, c)
	l.mu.Unlock()
}

func (l *nftLog) count(what string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return nftCalls(l.calls, what)
}

func (l *nftLog) reset() {
	l.mu.Lock()
	l.calls = nil
	l.mu.Unlock()
}

// matrixJSON is the matrix's answer as the REST layer sends it, keys sorted.
func matrixJSON(t testing.TB, f *Firewall) []byte {
	t.Helper()
	out, err := f.Action(context.Background(), fwschema.PolicyPath, "matrix", nil, "", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	// When the watch of the counters began is the moment the test ran: the golden holds a fixed one (A-4807).
	return lastHitSince.ReplaceAll(b, []byte(`"$1": "WATCH-START"`))
}

var lastHitSince = regexp.MustCompile(`"((?:default-)?last-hit-since)": "[^"]*"`)

const matrixGolden = "testdata/matrix-reftopo.json"

// The zone matrix answers what it answered before it was made faster: the golden file is the answer of the
// implementation before (master 1f94b0b12) over the reference topology's firewall, and MATRIX_GOLDEN=update
// writes it again. Every cell is compared, IPv4 and IPv6 sets alike (the WAN pairs' sources are counted from
// both families' sets). The control is the same topology with one rule moved to another pair, which must
// differ from the golden in that pair's counts and nowhere else.
func TestMatrixMatchesTheGolden(t *testing.T) {
	f, _, _ := matrixRig(t, 0, "")
	got := matrixJSON(t, f)
	if os.Getenv("MATRIX_GOLDEN") == "update" {
		if err := os.MkdirAll(filepath.Dir(matrixGolden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(matrixGolden, got, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s, %d bytes", matrixGolden, len(got))
	}
	want, err := os.ReadFile(matrixGolden)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("the matrix differs from the golden:\n%s", firstDiff(string(want), string(got)))
	}
	// The cells carry what the golden is about: counters, both families' sources, implicit rows, findings.
	var doc struct {
		Pairs []map[string]any `json:"pairs"`
	}
	if err := json.Unmarshal(want, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Pairs) != 20*22 {
		t.Errorf("%d pairs, want %d", len(doc.Pairs), 20*22)
	}
	var sources, counted, implicit float64
	for _, p := range doc.Pairs {
		s1, _ := p["source-connection-limit-sources"].(float64)
		s2, _ := p["source-connection-rate-sources"].(float64)
		c, _ := p["packets"].(float64)
		im, _ := p["implicit-row-count"].(float64)
		sources, counted, implicit = sources+s1+s2, counted+c, implicit+im
	}
	if sources == 0 || counted == 0 || implicit == 0 {
		t.Errorf("the golden has no sources (%v), packets (%v) or implicit rows (%v): it checks too little", sources, counted, implicit)
	}
	// The control: one rule moved.
	g, _, _ := matrixRig(t, 0, "rule")
	moved := matrixJSON(t, g)
	if string(moved) == string(want) {
		t.Error("a rule moved to another pair gives the golden's answer: the comparison can't fail")
	}
}

// The matrix reads the counters once, the table's set names once, and each set a pair needs that the table
// has once, IPv4 and IPv6 alike: no set the table doesn't have is asked for. The control is a table whose
// set names can't be read: every set is then asked for on its own, as before, and the answer is the same.
func TestMatrixReadsEachLoadedSetOnce(t *testing.T) {
	f, _, log := matrixRig(t, 0, "")
	golden, err := os.ReadFile(matrixGolden)
	if err != nil {
		t.Fatal(err)
	}
	log.reset()
	if got := matrixJSON(t, f); string(got) != string(golden) {
		t.Fatalf("the matrix differs from the golden:\n%s", firstDiff(string(golden), string(got)))
	}
	declared := map[string]bool{}
	for _, s := range f.Running().Out.Sets {
		declared[s.Name] = true
	}
	reads := map[string]int{}
	v4, v6 := 0, 0
	for _, c := range log.calls {
		if name, ok := strings.CutPrefix(c, "-j list set "+nft.Family+" "+nft.Table+" "); ok {
			reads[name]++
			if !declared[name] {
				t.Errorf("asked nft for %s, which the table doesn't have", name)
			}
			if strings.HasSuffix(name, "_v4") {
				v4++
			} else if strings.HasSuffix(name, "_v6") {
				v6++
			}
		}
	}
	for n, k := range reads {
		if k != 1 {
			t.Errorf("%s read %d times", n, k)
		}
	}
	if v4 == 0 || v6 == 0 {
		t.Errorf("sets read: %d IPv4, %d IPv6; the rig should need both", v4, v6)
	}
	if n := log.count("list counters"); n != 1 {
		t.Errorf("%d counter reads", n)
	}
	if n := log.count("-t list sets"); n != 1 {
		t.Errorf("%d set-name reads", n)
	}
	fast := len(log.calls)
	// The control: the set names can't be read.
	inner := f.fakeNft
	f.fakeNft = func(script string, args []string) (string, error) {
		if slices.Contains(args, "-t") {
			log.add(strings.Join(args, " "))
			return "", fmt.Errorf("nft: Operation not permitted")
		}
		return inner(script, args)
	}
	log.reset()
	if got := matrixJSON(t, f); string(got) != string(golden) {
		t.Fatalf("without the set names, the matrix differs from the golden:\n%s", firstDiff(string(golden), string(got)))
	}
	undeclared := 0
	for _, c := range log.calls {
		if name, ok := strings.CutPrefix(c, "-j list set "+nft.Family+" "+nft.Table+" "); ok && !declared[name] {
			undeclared++
		}
	}
	if undeclared == 0 || len(log.calls) <= fast {
		t.Errorf("without the set names: %d runs (%d with them), %d for sets the table lacks", len(log.calls), fast, undeclared)
	}
	t.Logf("nft runs a matrix: %d, and %d without the set names", fast, len(log.calls))
}

// What is read ahead for a pair is each of its live sets, on both families: a WAN zone's pair has a source limit
// and rate, each with its sets of who is over, IPv4 and IPv6, and a pair with a per-source log budget its two
// sets. The control is a pair of two inside zones, which has none.
func TestPairSetsAreEachFamilysLiveSets(t *testing.T) {
	_, e, _ := matrixRig(t, 0, "")
	c := e.HeldConfig()
	got := pairSets(c, fwschema.Pair{From: "INTERNET", To: "DMZ"})
	for _, prefix := range []string{"pcl_", "pclo_", "pcr_", "pcro_"} {
		for _, fam := range []string{"_v4", "_v6"} {
			if !slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, prefix) && strings.HasSuffix(n, fam) }) {
				t.Errorf("INTERNET>DMZ: no %s...%s set in %v", prefix, fam, got)
			}
		}
	}
	if b := pairSets(c, fwschema.Pair{From: "LAB", To: "TRUST"}); len(b) != 2 || !strings.HasSuffix(b[0], "4") && !strings.HasSuffix(b[1], "4") {
		t.Errorf("LAB>TRUST, a per-source log budget: %v", b)
	}
	if n := pairSets(c, fwschema.Pair{From: "TRUST", To: "SERVERS"}); len(n) != 0 {
		t.Errorf("TRUST>SERVERS has no live set, but %v", n)
	}
}

func firstDiff(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := 0; i < max(len(al), len(bl)); i++ {
		var x, y string
		if i < len(al) {
			x = al[i]
		}
		if i < len(bl) {
			y = bl[i]
		}
		if x != y {
			lo := max(0, i-8)
			return fmt.Sprintf("line %d:\n golden: %q\n now:    %q\ncontext before: %s", i+1, x, y, strings.Join(al[lo:i], "\n"))
		}
	}
	return "lengths differ"
}

// FW_MEASURE=1: the matrix over the reference topology, with each nft run costing what it costs on the
// reference box (2.5 ms, a process start, measured there), and a CPU profile to FW_PROFILE if set.
func TestMeasureMatrix(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("a measurement; FW_MEASURE=1")
	}
	for _, per := range []time.Duration{0, 2500 * time.Microsecond} {
		f, _, log := matrixRig(t, per, "")
		matrixJSON(t, f)
		log.reset()
		if p := os.Getenv("FW_PROFILE"); p != "" && per == 0 {
			fh, err := os.Create(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := pprof.StartCPUProfile(fh); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 20; i++ {
				matrixJSON(t, f)
			}
			pprof.StopCPUProfile()
			fh.Close()
			log.reset()
		}
		var ds []time.Duration
		for i := 0; i < 7; i++ {
			t0 := time.Now()
			matrixJSON(t, f)
			ds = append(ds, time.Since(t0))
		}
		slices.Sort(ds)
		t.Logf("nft %v a run: median %v (min %v, max %v), %d nft runs a matrix", per, ds[3], ds[0], ds[6], len(log.calls)/7)
	}
	var _ = nft.Family
}
