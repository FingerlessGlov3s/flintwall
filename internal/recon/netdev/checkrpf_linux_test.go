//go:build linux

package netdev

import (
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// On the kernel: the rules addCheckRules writes for a check by WAN1, put in a
// namespace with iproute2, no route to the target in main, and a zone rpf as compileRPF writes it.
// The probe's reply comes back on both families, loose and strict, and the box's own unmarked
// traffic to the target goes by main. The controls: with the reply rule taken out no reply comes
// back, so the filter is on and the rule is what lets it by; and with the rule unscoped, as before,
// the box's own traffic to the target goes by dead WAN1.
func TestCheckReplyComesBackUnderRPF(t *testing.T) {
	inNetns(t)
	isp := fmt.Sprintf("r15isp%d", time.Now().UnixNano()%100000)
	if out, err := exec.Command("ip", "netns", "add", isp).CombinedOutput(); err != nil {
		t.Skipf("no named namespace for the far side: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "netns", "del", isp).Run() })
	for _, c := range [][]string{
		{"ip", "link", "set", "lo", "up"},
		{"ip", "link", "add", "wan1", "type", "veth", "peer", "name", "u1", "netns", isp},
		{"ip", "link", "add", "wan2", "type", "veth", "peer", "name", "u2", "netns", isp},
		{"ip", "addr", "add", "192.0.2.1/24", "dev", "wan1"}, {"ip", "addr", "add", "2001:db8:1::1/64", "dev", "wan1", "nodad"},
		{"ip", "addr", "add", "198.51.100.1/24", "dev", "wan2"}, {"ip", "addr", "add", "2001:db8:2::1/64", "dev", "wan2", "nodad"},
		{"ip", "link", "set", "wan1", "up"}, {"ip", "link", "set", "wan2", "up"},
		{"ip", "-n", isp, "link", "set", "lo", "up"}, {"ip", "-n", isp, "link", "set", "u1", "up"}, {"ip", "-n", isp, "link", "set", "u2", "up"},
		{"ip", "-n", isp, "addr", "add", "192.0.2.254/24", "dev", "u1"}, {"ip", "-n", isp, "addr", "add", "2001:db8:1::fe/64", "dev", "u1", "nodad"},
		{"ip", "-n", isp, "addr", "add", "198.51.100.254/24", "dev", "u2"}, {"ip", "-n", isp, "addr", "add", "2001:db8:2::fe/64", "dev", "u2", "nodad"},
		{"ip", "-n", isp, "addr", "add", "203.0.113.250/32", "dev", "lo"}, {"ip", "-n", isp, "addr", "add", "2001:db8:fa::250/128", "dev", "lo"},
	} {
		sh(t, c...)
	}
	for _, k := range []string{"all", "default", "wan1", "wan2"} {
		sh(t, "sysctl", "-qw", "net.ipv4.conf."+k+".rp_filter=0") // the zone's filter alone
	}
	const c4, c6 = "01J000000000000000000000C4", "01J000000000000000000000C6"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		ck, ad := o["/routing/check"], o["/ip/address"]
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A1", map[string]any{"address": "192.0.2.1/24", "interface": "wan1"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A2", map[string]any{"address": "2001:db8:1::1/64", "interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, c4, map[string]any{"name": "v4", "target": "203.0.113.250", "gateway": "192.0.2.254", "source-interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, c6, map[string]any{"name": "v6", "target": "2001:db8:fa::250", "gateway": "2001:db8:1::fe", "source-interface": "wan1"}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolTable: {c4: 1100, c6: 1101}, schema.PoolRoutingMark: {c4: 1, c6: 2}}
	rd, err := (&Rules{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	cd, _ := (&Checks{}).Desired(e)
	marks := map[int]uint32{}
	for _, sp := range cd.(ChecksDesired).Specs {
		marks[familyInt(netip.MustParseAddr(sp.Target))] = sp.Mark
	}
	sh(t, "ip", "route", "add", "203.0.113.250/32", "via", "192.0.2.254", "dev", "wan1", "table", "1100")
	sh(t, "ip", "-6", "route", "add", "2001:db8:fa::250/128", "via", "2001:db8:1::fe", "dev", "wan1", "table", "1101")
	var reply []RuleSpec
	for _, r := range rd.(*RulesDesired).Rules {
		if !strings.HasPrefix(r.Owner, "check:") {
			continue
		}
		if r.IIF == "lo" {
			reply = append(reply, r)
		}
		sh(t, ruleArgs("add", r)...)
	}
	if len(reply) != 2 {
		t.Fatalf("the reply rules: %+v", reply)
	}
	probe := func(fam int) bool {
		target, flag := "203.0.113.250", "-4"
		if fam == 6 {
			target, flag = "2001:db8:fa::250", "-6"
		}
		return exec.Command("ping", flag, "-c1", "-W1", "-m", strconv.FormatUint(uint64(marks[fam]), 10), target).Run() == nil
	}
	rpf := func(lookup string) {
		exec.Command("nft", "delete", "table", "inet", "r15").Run()
		if lookup == "" {
			return
		}
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(fmt.Sprintf(`table inet r15 {
	set z { type ifname; elements = { "wan1", "wan2" }; }
	chain raw {
		type filter hook prerouting priority raw;
		iifname @z meta nfproto ipv4 ip saddr != 0.0.0.0 %s counter drop
		iifname @z meta nfproto ipv6 ip6 saddr != :: %s counter drop
	}
}
`, lookup, lookup))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v %s", err, out)
		}
	}
	t.Cleanup(func() { rpf("") })
	for _, mode := range []struct{ name, lookup string }{{"loose", "fib saddr oif missing"}, {"strict", "fib saddr . iif oif missing"}} {
		rpf(mode.lookup)
		for _, fam := range []int{4, 6} {
			if !probe(fam) {
				t.Errorf("rpf %s, IPv%d: the probe's reply didn't come back", mode.name, fam)
			}
		}
		// The control: without the reply rule the filter drops it, so the rule is what lets it by.
		for _, r := range reply {
			sh(t, ruleArgs("del", r)...)
		}
		for _, fam := range []int{4, 6} {
			if probe(fam) {
				t.Errorf("the control, rpf %s, IPv%d: a reply came back with no reply rule, so the filter isn't on and this proves nothing", mode.name, fam)
			}
		}
		for _, r := range reply {
			sh(t, ruleArgs("add", r)...)
		}
	}
	// WAN1's default is out and WAN2's in: the box's own traffic to the target takes WAN2.
	sh(t, "ip", "route", "add", "default", "via", "198.51.100.254", "dev", "wan2")
	sh(t, "ip", "-6", "route", "add", "default", "via", "2001:db8:2::fe", "dev", "wan2")
	way := func(fam int) string {
		target, flag := "203.0.113.250", "-4"
		if fam == 6 {
			target, flag = "2001:db8:fa::250", "-6"
		}
		out := sh(t, "ip", flag, "route", "get", target)
		if strings.Contains(out, "dev wan1") {
			return "wan1"
		}
		if strings.Contains(out, "dev wan2") {
			return "wan2"
		}
		return out
	}
	for _, fam := range []int{4, 6} {
		if got := way(fam); got != "wan2" {
			t.Errorf("IPv%d: the box's own traffic to the target goes by %s, not by main's default", fam, got)
		}
		if !probe(fam) {
			t.Errorf("IPv%d, strict, WAN2's default in main: the probe's reply didn't come back", fam)
		}
	}
	// The control: the rule as it was, unscoped, takes it by dead WAN1.
	for _, r := range reply {
		sh(t, ruleArgs("del", r)...)
		r.Src = netip.Prefix{}
		sh(t, ruleArgs("add", r)...)
	}
	for _, fam := range []int{4, 6} {
		if got := way(fam); got != "wan1" {
			t.Errorf("the control, IPv%d: with the rule unscoped the box's own traffic should go by WAN1, the check's path, and went by %s", fam, got)
		}
	}
}

// ruleArgs is `ip rule <verb>` for a rule, from its fields.
func ruleArgs(verb string, r RuleSpec) []string {
	args := []string{"ip", "-" + strconv.Itoa(r.Family), "rule", verb, "pref", strconv.Itoa(r.Pref)}
	if r.Src.IsValid() {
		args = append(args, "from", r.Src.String())
	}
	if r.Dst.IsValid() {
		args = append(args, "to", r.Dst.String())
	}
	if r.IIF != "" {
		args = append(args, "iif", r.IIF)
	}
	if r.HasMark {
		args = append(args, "fwmark", fmt.Sprintf("%#x/%#x", r.Mark, r.Mask))
	}
	if r.Action == frBlackhole {
		return append(args, "blackhole")
	}
	return append(args, "lookup", strconv.FormatUint(uint64(r.Table), 10))
}

// T-CHECK-SHARED on the kernel (A-5174, finding F7). Two checks probe the same three targets, WAN1's by its
// gateway and WAN2's by its own, with the rules Rules.Desired writes and the private routes
// Routes.Desired wants, put in with iproute2, a strict zone rpf as compileRPF writes it, and main sending
// the targets by a third link, wan3. Every probe of both checks gets its reply, by its own link; the
// box's own unmarked traffic to the targets goes by main's wan3, on both families. The controls: with no
// reply rule no probe gets a reply under the strict filter, and with the reply rules made unscoped, as
// they were with no source known, the box's own traffic goes by a check's link (F7's capture).
func TestTwoChecksShareTargets(t *testing.T) {
	inNetns(t)
	kernelAddrs(t, nil)
	far := fmt.Sprintf("shfar%d", time.Now().UnixNano()%100000)
	if out, err := exec.Command("ip", "netns", "add", far).CombinedOutput(); err != nil {
		t.Skipf("no named namespace for the far side: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "netns", "del", far).Run() })
	cmds := [][]string{{"ip", "link", "set", "lo", "up"}, {"ip", "-n", far, "link", "set", "lo", "up"}}
	for i, n := range []string{"1", "2", "3"} {
		v4, v6 := []string{"192.0.2", "198.51.100", "203.0.113"}[i], "2001:db8:"+n+"::"
		cmds = append(cmds,
			[]string{"ip", "link", "add", "wan" + n, "type", "veth", "peer", "name", "u" + n, "netns", far},
			[]string{"ip", "addr", "add", v4 + ".1/24", "dev", "wan" + n}, []string{"ip", "addr", "add", v6 + "1/64", "dev", "wan" + n, "nodad"},
			[]string{"ip", "link", "set", "wan" + n, "up"}, []string{"ip", "-n", far, "link", "set", "u" + n, "up"},
			[]string{"ip", "-n", far, "addr", "add", v4 + ".254/24", "dev", "u" + n}, []string{"ip", "-n", far, "addr", "add", v6 + "fe/64", "dev", "u" + n, "nodad"})
	}
	targets4 := []string{"203.0.113.201", "203.0.113.202", "203.0.113.203"}
	targets6 := []string{"2001:db8:fa::1", "2001:db8:fa::2", "2001:db8:fa::3"}
	for i := range targets4 {
		cmds = append(cmds, []string{"ip", "-n", far, "addr", "add", targets4[i] + "/32", "dev", "lo"}, []string{"ip", "-n", far, "addr", "add", targets6[i] + "/128", "dev", "lo"})
	}
	for _, c := range cmds {
		sh(t, c...)
	}
	for _, k := range []string{"all", "default", "wan1", "wan2", "wan3"} {
		sh(t, "sysctl", "-qw", "net.ipv4.conf."+k+".rp_filter=0") // the zone's filter alone
	}
	// main sends the targets by wan3, which no check uses.
	for i := range targets4 {
		sh(t, "ip", "route", "add", targets4[i]+"/32", "via", "203.0.113.254", "dev", "wan3")
		sh(t, "ip", "-6", "route", "add", targets6[i]+"/128", "via", "2001:db8:3::fe", "dev", "wan3")
	}
	const a4, b4, a6, b6 = "01J0000000000000000000SA41", "01J0000000000000000000SB41", "01J0000000000000000000SA61", "01J0000000000000000000SB61"
	list := func(l []string) []any {
		out := make([]any, len(l))
		for i, s := range l {
			out[i] = s
		}
		return out
	}
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		ck, ad := o["/routing/check"], o["/ip/address"]
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A1", map[string]any{"address": "192.0.2.1/24", "interface": "wan1"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A2", map[string]any{"address": "2001:db8:1::1/64", "interface": "wan1"}))
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A3", map[string]any{"address": "198.51.100.1/24", "interface": "wan2"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A4", map[string]any{"address": "2001:db8:2::1/64", "interface": "wan2"}))
		b.Put(ck.Path, row(t, ck, a4, map[string]any{"name": "wan1-4", "target": list(targets4), "gateway": "192.0.2.254", "source-interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, b4, map[string]any{"name": "wan2-4", "target": list(targets4), "gateway": "198.51.100.254", "source-interface": "wan2"}))
		b.Put(ck.Path, row(t, ck, a6, map[string]any{"name": "wan1-6", "target": list(targets6), "gateway": "2001:db8:1::fe", "source-interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, b6, map[string]any{"name": "wan2-6", "target": list(targets6), "gateway": "2001:db8:2::fe", "source-interface": "wan2"}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolTable: {a4: 1100, b4: 1101, a6: 1102, b6: 1103}, schema.PoolRoutingMark: {a4: 1, b4: 2, a6: 3, b6: 4}}
	rd, err := (&Rules{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := (&Routes{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routes.(*RoutesDesired).Routes {
		if r.Kind != "probe" || len(r.Hops) != 1 {
			continue
		}
		sh(t, "ip", "-"+strconv.Itoa(r.Family()), "route", "add", r.Dst.String(), "via", r.Hops[0].Addr.String(), "dev", r.Hops[0].Dev, "table", strconv.FormatUint(uint64(r.Table), 10))
	}
	cd, _ := (&Checks{}).Desired(e)
	specs := cd.(ChecksDesired).Specs
	var reply []RuleSpec
	for _, r := range rd.(*RulesDesired).Rules {
		if !strings.HasPrefix(r.Owner, "check:") {
			continue
		}
		if r.IIF == "lo" {
			reply = append(reply, r)
		}
		sh(t, ruleArgs("add", r)...)
	}
	if len(reply) != 12 {
		t.Fatalf("a reply rule for each of 4 checks' 3 targets: %d", len(reply))
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(`table inet shr {
	set z { type ifname; elements = { "wan1", "wan2", "wan3" }; }
	chain raw {
		type filter hook prerouting priority raw;
		iifname @z meta nfproto ipv4 ip saddr != 0.0.0.0 fib saddr . iif oif missing counter drop
		iifname @z meta nfproto ipv6 ip6 saddr != :: fib saddr . iif oif missing counter drop
	}
}
`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("nft", "delete", "table", "inet", "shr").Run() })
	// pings is how many of a check's targets answer its marked probes, and the links the kernel sends
	// them by.
	pings := func(id string) (int, []string) {
		sp := specs[id]
		n, devs := 0, []string{}
		for _, tg := range sp.targetList() {
			flag := "-4"
			if strings.Contains(tg, ":") {
				flag = "-6"
			}
			mark := strconv.FormatUint(uint64(sp.Mark), 10)
			if exec.Command("ping", flag, "-c1", "-W1", "-m", mark, tg).Run() == nil {
				n++
			}
			out := sh(t, "ip", flag, "route", "get", tg, "mark", mark)
			for _, w := range []string{"wan1", "wan2", "wan3"} {
				if strings.Contains(out, "dev "+w+" ") {
					devs = append(devs, w)
				}
			}
		}
		return n, devs
	}
	own := func(flag, tg string) string {
		out := sh(t, "ip", flag, "route", "get", tg)
		for _, w := range []string{"wan1", "wan2", "wan3"} {
			if strings.Contains(out, "dev "+w+" ") {
				return w
			}
		}
		return out
	}
	for id, dev := range map[string]string{a4: "wan1", b4: "wan2", a6: "wan1", b6: "wan2"} {
		n, devs := pings(id)
		if n != 3 {
			t.Errorf("%s: %d of 3 targets answered its probes under strict rpf, wanted all", specs[id].Name, n)
		}
		if !slices.Equal(devs, []string{dev, dev, dev}) {
			t.Errorf("%s: its probes go by %v, wanted %s for each", specs[id].Name, devs, dev)
		}
	}
	for i := range targets4 {
		if got := own("-4", targets4[i]); got != "wan3" {
			t.Errorf("IPv4: the box's own traffic to %s goes by %s, not main's wan3", targets4[i], got)
		}
		if got := own("-6", targets6[i]); got != "wan3" {
			t.Errorf("IPv6: the box's own traffic to %s goes by %s, not main's wan3", targets6[i], got)
		}
	}
	if exec.Command("ping", "-4", "-c1", "-W1", targets4[0]).Run() != nil || exec.Command("ping", "-6", "-c1", "-W1", targets6[0]).Run() != nil {
		t.Error("the box's own ping to a shared target, by main's wan3, got no reply")
	}
	// The first control: with no reply rule the strict filter drops every reply, so the filter is live and
	// the scoped rules are what let the replies in.
	for _, r := range reply {
		sh(t, ruleArgs("del", r)...)
	}
	for _, id := range []string{a4, b4, a6, b6} {
		if n, _ := pings(id); n != 0 {
			t.Errorf("the control, %s: with no reply rule %d of 3 targets still answered under strict rpf, so the filter isn't what this test reads", specs[id].Name, n)
		}
	}
	// The second: the reply rules unscoped, as they were with no source known. The kernel's fib lookup for
	// the filter is held to the interface the reply came in by, so a table whose route leaves by another
	// link is passed over and the other check's rule matches: neither check loses its replies (measured,
	// kernel 6.18). What the unscoped rule does do is F7's capture: the box's own traffic to the target
	// goes by a check's path, not main's.
	for _, r := range reply {
		r.Src = netip.Prefix{}
		sh(t, ruleArgs("add", r)...)
	}
	for _, id := range []string{a4, b4, a6, b6} {
		n, _ := pings(id)
		t.Logf("with the rules unscoped, %s: %d of 3 targets answered", specs[id].Name, n)
	}
	if got := own("-4", targets4[0]); got != "wan1" && got != "wan2" {
		t.Errorf("the control, IPv4: with the rules unscoped the box's own traffic should be taken by a check's path, and went by %s", got)
	}
	if got := own("-6", targets6[0]); got != "wan1" && got != "wan2" {
		t.Errorf("the control, IPv6: with the rules unscoped the box's own traffic should be taken by a check's path, and went by %s", got)
	}
}
