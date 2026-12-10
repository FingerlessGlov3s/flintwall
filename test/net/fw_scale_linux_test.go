//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func memAvailable(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`MemAvailable:\s+(\d+) kB`).FindSubmatch(data)
	n, _ := strconv.Atoi(string(m[1]))
	return n / 1024
}

// nftPeak runs what the control plane runs, and says what it cost at its peak. The memory spike saw
// nft take 559 MiB to replace large sets and 674 MiB to read them, so what's run has to stay small.
// The peak is the command's own (peakOf): a direct read of the child's rusage starts at this process's size.
func nftPeak(t *testing.T, n *NS, stdin string, args ...string) (int, time.Duration) {
	t.Helper()
	start := time.Now()
	kb, out, err := peakOf(stdin, "ip", append([]string{"netns", "exec", n.Name, "nft"}, args...)...)
	took := time.Since(start)
	if err != nil {
		t.Errorf("nft %v: %v\n%s", args, err, out)
	}
	return kb / 1024, took
}

// T-ALIAS-6 and "Large aliases" in the IPv6 edge cases: real country and AS data, if it's given, with
// an alias of every country, on this box's memory. The data never leaves the VM, and nothing derived
// from it goes in the repo: only these numbers are reported.
//
//	FLINTWALL_MMDB=/root/maxmind nettest -test.run TestRealCountryData
func TestRealCountryData(t *testing.T) {
	dir := os.Getenv("FLINTWALL_MMDB")
	if dir == "" {
		t.Skip("needs FLINTWALL_MMDB: a directory with GeoLite2-Country.mmdb and GeoLite2-ASN.mmdb, which aren't in the repo")
	}
	country, asn := filepath.Join(dir, "GeoLite2-Country.mmdb"), filepath.Join(dir, "GeoLite2-ASN.mmdb")
	l := newAliasLab(t)
	before := memAvailable(t)
	var codes []string
	for _, c := range strings.Fields(`AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW`) {
		codes = append(codes, c)
	}
	x := l.b.Begin()
	x.Set("/firewall/ip-database", "", obj{"provider": "file", "file": country, "asn-file": asn})
	x.Add("/firewall/alias-list", obj{"name": "uk", "type": "geoip", "geoip-country": []string{"GB"}})
	x.Add("/firewall/alias-list", obj{"name": "everywhere", "type": "geoip", "geoip-country": codes})
	// Which networks to look at is given at the time, as real ones have no place in this repo.
	var asns []int
	for _, s := range strings.Fields(os.Getenv("FLINTWALL_MMDB_ASNS")) {
		n, _ := strconv.Atoi(s)
		asns = append(asns, n)
	}
	if len(asns) == 0 {
		asns = []int{64500}
	}
	x.Add("/firewall/alias-list", obj{"name": "big-as", "type": "bgp-asn", "asn": asns})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "src-alias": "uk", "name": "uk"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "src-alias": "everywhere", "name": "everywhere"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "src-alias": "big-as", "name": "big-as"})
	start := time.Now()
	r := x.commitAcked()
	took := time.Since(start)
	if r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	t.Logf("the commit took %s", took.Round(time.Millisecond))
	var v4, v6 int
	eventually(t, 120*time.Second, "the sets are filled", func() bool {
		st := l.b.Status("/firewall/alias-list", "everywhere")
		v4, v6 = num(st["count-v4"]), num(st["count-v6"])
		return v4 > 1000 && v6 > 1000
	})
	st := l.b.Status("/firewall/alias-list", "uk")
	t.Logf("every country: %d IPv4 ranges, %d IPv6. The UK: %v IPv4, %v IPv6", v4, v6, st["count-v4"], st["count-v6"])
	st = l.b.Status("/firewall/alias-list", "big-as")
	t.Logf("the AS numbers given: %v IPv4, %v IPv6", st["count-v4"], st["count-v6"])
	time.Sleep(2 * time.Second)
	after := memAvailable(t)
	t.Logf("memory available: %d MiB, then %d MiB, so %d MiB in all, kernel and daemon", before, after, before-after)
	// A lookup of an IPv6 address on real data agrees with itself: its country is in the country's alias.
	for _, addr := range strings.Fields(os.Getenv("FLINTWALL_MMDB_ADDRESSES")) {
		info := l.b.Action("/rest/firewall/ip-database/action/info", obj{"addresses": []string{addr}})
		if rows, _ := info["addresses"].([]any); len(rows) != 1 || rows[0].(obj)["country"] == nil {
			t.Errorf("a lookup on real data found nothing: %v", info)
		}
	}
	// What the control plane runs, with these sets loaded, by what each costs at its peak.
	check := l.b.Action("/rest/firewall/settings/action/compile", obj{})
	text := fmt.Sprint(check["text"])
	scratch := newNS(t, "scratch")
	mib, d := nftPeak(t, scratch, text, "-c", "-f", "-")
	t.Logf("nft, the whole ruleset checked in a namespace of its own, as every commit does: %d MiB at its peak, %s", mib, d.Round(time.Millisecond))
	if mib > 100 {
		t.Errorf("the check takes %d MiB", mib)
	}
	for _, c := range []struct {
		what  string
		stdin string
		args  []string
	}{
		{"the terse listing every pass reads", "", []string{"-t", "-s", "list", "table", "inet", "flintwall"}},
		{"counters", "", []string{"-j", "list", "counters", "table", "inet", "flintwall"}},
		{"one chain replaced", "flush chain inet flintwall nat_pre\n", []string{"-f", "-"}},
		{"one small set", "", []string{"-s", "list", "set", "inet", "flintwall", "z_LAN"}},
	} {
		mib, d := nftPeak(t, l.b.NS, c.stdin, c.args...)
		t.Logf("nft, %s: %d MiB at its peak, %s", c.what, mib, d.Round(time.Millisecond))
		if mib > 100 {
			t.Errorf("%s: %d MiB at its peak: this is what the memory spike said to keep away from", c.what, mib)
		}
	}
	// And a commit with these sets in place, which is the cost that can't be avoided.
	x = l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"9"}, "name": "unrelated"})
	start = time.Now()
	x.apply()
	t.Logf("an unrelated commit, with these loaded: %s", time.Since(start).Round(time.Millisecond))
	// A restart: it doesn't know the kernel's contents past the limit, so it reloads them.
	start = time.Now()
	l.b.Stop()
	l.b.Start()
	eventually(t, 120*time.Second, "the daemon's back, and answering", func() bool { return l.b.revisions() > 0 })
	t.Logf("restarted, in %s", time.Since(start).Round(time.Millisecond))
}

// T-ALIAS-11's size for a feed: 400,000 lines through the whole path, with what it costs. On both
// families, as IPv6 data aggregates differently. Numbers are reported, and the kernel's read back.
func TestLargeFeed(t *testing.T) {
	if os.Getenv("FLINTWALL_SCALE") == "" {
		t.Skip("takes a while, and is asked for with FLINTWALL_SCALE=1")
	}
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			l := newAliasLab(t)
			feed := startFeed(t, l.wan.ns, joinPort(l.wan.addr4, 8000))
			n := 400000
			feed.set(t, strings.Join(bigFeed(f, 0, n), "\n")+"\n")
			before := memAvailable(t)
			x := l.b.Begin()
			x.Add("/firewall/alias-list", obj{"name": "big", "type": "url-refresh", "url": feed.url, "allow-http": true, "max-entries": 1000000, "max-shrink": 100})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "big", "action": "drop", "name": "block"})
			x.apply()
			start := time.Now()
			eventually(t, 120*time.Second, "the feed is in the set", func() bool {
				return num(l.b.Status("/firewall/alias-list", "big")["count-v"+f.pick("4", "6")]) == n
			})
			t.Logf("%s: 400,000 lines fetched, parsed and loaded in %s", f.name, time.Since(start).Round(time.Millisecond))
			time.Sleep(3 * time.Second)
			t.Logf("%s: memory available: %d MiB, then %d MiB", f.name, before, memAvailable(t))
			t.Logf("%s: the daemon's peak so far, netlink reads of the set included: %d MiB", f.name, daemonPeak(t, l.b))
			// What a commit runs, with this much loaded: the spike saw nft take 674 MiB to read as much.
			check := l.b.Action("/rest/firewall/settings/action/compile", obj{})
			if check["check"] != "ok" {
				t.Errorf("%s: the compile view's check: %v", f.name, check["check"])
			}
			scratch := newNS(t, "scratch")
			word := f.pick("ip", "ip6")
			for _, c := range []struct {
				what, stdin string
				ns          *NS
				args        []string
			}{
				{"the whole ruleset checked in a namespace of its own, as every commit does", fmt.Sprint(check["text"]), scratch, []string{"-c", "-f", "-"}},
				{"the terse listing every pass reads", "", l.b.NS, []string{"-t", "-s", "list", "table", "inet", "flintwall"}},
				{"a chain changed, with a rule on this set", "add chain inet flintwall z_probe\nadd rule inet flintwall z_probe " + word + " saddr @l_big_v" + f.pick("4", "6") + " accept\nflush chain inet flintwall z_probe\ndelete chain inet flintwall z_probe\n", l.b.NS, []string{"-f", "-"}},
			} {
				mib, d := nftPeak(t, c.ns, c.stdin, c.args...)
				t.Logf("%s: nft, %s: %d MiB at its peak, %s", f.name, c.what, mib, d.Round(time.Millisecond))
				if mib > 100 {
					t.Errorf("%s: %d MiB at its peak: this is what the memory spike said to keep away from", c.what, mib)
				}
			}
			// A commit with this loaded, and what it costs.
			y := l.b.Begin()
			y.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"9"}, "name": "unrelated"})
			begun := time.Now()
			y.apply()
			t.Logf("%s: an unrelated commit, with this loaded: %s", f.name, time.Since(begun).Round(time.Millisecond))
			// A 1% change.
			next := bigFeed(f, 4000, n)
			feed.set(t, strings.Join(next, "\n")+"\n")
			start = time.Now()
			l.b.Action("/rest/firewall/alias-list/big/action/refresh", obj{})
			// When it's in the kernel, by the daemon's own read-back, as asking nft costs more than the change.
			was := fmt.Sprint(l.b.Status("/firewall/alias-list", "big")["last-success"])
			eventually(t, 120*time.Second, "the 1% change has been fetched", func() bool {
				return fmt.Sprint(l.b.Status("/firewall/alias-list", "big")["last-success"]) != was
			})
			eventually(t, 120*time.Second, "the 1% change has been applied", func() bool {
				return strings.Contains(l.b.Log(), "alias's data changed")
			})
			t.Logf("%s: a 1%% difference applied in about %s", f.name, time.Since(start).Round(time.Millisecond))
			start = time.Now()
			if !setHas(t, l.b.NS, "l_big_v"+f.pick("4", "6"), next[len(next)-1]) {
				t.Errorf("%s: the kernel doesn't have what was added", f.name)
			}
			t.Logf("%s: nft reading one element of it took %s", f.name, time.Since(start).Round(time.Millisecond))
			t.Logf("%s: the daemon's peak after that change: %d MiB", f.name, daemonPeak(t, l.b))
		})
	}
}

// daemonPeak is the most memory the daemon has held, from the kernel's own count.
func daemonPeak(t *testing.T, b *Box) int {
	t.Helper()
	out, err := exec.Command("pgrep", "-f", "flintwalld --root "+filepath.Join(b.dir, "root")).Output()
	if err != nil {
		t.Fatalf("finding the daemon: %v", err)
	}
	data, err := os.ReadFile("/proc/" + strings.Fields(string(out))[0] + "/status")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`VmHWM:\s+(\d+) kB`).FindSubmatch(data)
	n, _ := strconv.Atoi(string(m[1]))
	return n / 1024
}

// setHas asks the kernel for one element, not the whole set.
func setHas(t testing.TB, n *NS, set, elem string) bool {
	_, err := n.Try("nft", "get", "element", "inet", "flintwall", set, "{", elem, "}")
	return err == nil
}
