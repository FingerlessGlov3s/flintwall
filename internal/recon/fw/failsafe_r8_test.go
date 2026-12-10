package fw

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// The failsafe's output chain lets the web side answer the connections it was handed (the
// failsafe's own web way in), ahead of its drop, as the core's table does; nothing new leaves it.
// The rule order is read from the script, since nft takes the first verdict. Controls: a helper
// that serves nothing (the connection log's user) has no such accept, and the web side's drop is
// still there after its accept, so a new connection from it is dropped.
func TestFailsafeLetsTheWebSideAnswer(t *testing.T) {
	script := failsafeScript(&Desired{})
	out := script[strings.Index(script, "chain output"):]
	accept := strings.Index(out, "meta skuid 988 ct state established,related accept")
	drop := strings.Index(out, "meta skuid 988 drop")
	if accept < 0 || drop < 0 || accept > drop {
		t.Fatalf("the web side's answers are not let out ahead of its drop:\n%s", out)
	}
	if strings.Contains(out, "meta skuid 992 ct state") || !strings.Contains(out, "meta skuid 992 drop") {
		t.Errorf("a helper that serves nothing is let answer, or not dropped:\n%s", out)
	}
	// The answers' accept names the web side's uid alone: no line accepts established traffic for any uid.
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "established") && !strings.Contains(l, "skuid 988") {
			t.Errorf("an established accept for more than the web side: %q", l)
		}
	}
}

// webRow sets /system/service/web's fields on a failsafe config.
func webRow(t *testing.T, e *schema.Effective, fields map[string]any) *schema.Effective {
	t.Helper()
	b := e.Config.Edit()
	row := schema.NewRow(schema.SingletonID, "")
	for k, v := range fields {
		val, err := e.Registry.Object(fwschema.WebServicePath).Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		row = row.With(k, val)
	}
	b.Put(fwschema.WebServicePath, row)
	e.Config = b.Done()
	return e
}

// A box managed over the web UI alone keeps router advertisements, echo and the DHCP
// replies on its web zone's interfaces in the failsafe, both families (DHCPv4 and DHCPv6's lines are
// read), with ssh off too. Controls: with web off as well nothing is a management interface, and a zone
// that manages neither is never one.
func TestFailsafeTakesTheWebZonesAsManagementInterfaces(t *testing.T) {
	webZone := map[string]any{"name": "W", "interfaces": []any{"t2"}, "management": []any{"web"}}
	e := failsafeConfig(t, map[string]any{"disabled": true}, webZone, plainZone)
	d := &Desired{Failsafe: failsafeWays(e, nil), FailsafeIfs: failsafeIfaces(e.Config)}
	script := failsafeScript(d)
	for _, want := range []string{
		`iifname { "t2" } meta nfproto ipv4 tcp dport { 443 } accept`,
		`iifname { "t2" } meta nfproto ipv6 tcp dport { 443 } accept`,
		`iifname { "t2" } ip6 saddr fe80::/10 icmpv6 type { nd-router-solicit, nd-router-advert, nd-redirect } ip6 hoplimit 255 accept`,
		`iifname { "t2" } udp sport 67 udp dport 68 accept`,
		`iifname { "t2" } ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("no %q in\n%s", want, script)
		}
	}
	if strings.Contains(script, `"t1"`) {
		t.Errorf("a zone that manages nothing is a management interface:\n%s", script)
	}
	off := webRow(t, failsafeConfig(t, map[string]any{"disabled": true}, webZone, plainZone), map[string]any{"disabled": true})
	if got := failsafeIfaces(off.Config); len(got) != 0 {
		t.Errorf("with ssh and web off, the management interfaces are %q", got)
	}
	// web off, ssh on: the ssh zone alone
	on := webRow(t, failsafeConfig(t, nil, mgmtZone, webZone), map[string]any{"disabled": true})
	if got := failsafeIfaces(on.Config); len(got) != 1 || got[0] != `"t0"` {
		t.Errorf("with web off, the management interfaces are %q, want the ssh zone's", got)
	}
}

// bootListing is what nft lists for the boot table with the management port eth9, written by hand
// from bootstrap.nft.in.
const bootListing = `table inet flintwall_bootstrap {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid drop
		iifname "eth9" tcp dport 22 accept
		iifname "eth9" icmp type { echo-request, destination-unreachable, time-exceeded } accept
		iifname "eth9" udp sport 67 udp dport 68 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

// A failsafe entered before anything compiled knows no config's way in. The boot table's
// SSH line becomes its way in, the management port its management interface (so the DHCP replies and
// router advertisements still come in there), and the boot table is not destroyed (A-3949). Controls:
// with no boot table the failsafe still loads and says no way in is known, and once a running build
// has compiled its ways are used and the boot table goes as before.
func TestAFailsafeWithNoWayKnownKeepsTheBootTablesWay(t *testing.T) {
	var loads []string
	var destroyed bool
	boot := true
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	f.fakeNft = func(script string, args []string) (string, error) {
		switch {
		case strings.Join(args, " ") == "-t list table inet "+BootstrapTable:
			if !boot {
				return "", errors.New("nft list table: No such file or directory")
			}
			return bootListing, nil
		case strings.Contains(script, "destroy table"):
			destroyed = true
		case script != "":
			loads = append(loads, script)
		}
		return "", nil
	}
	if err := f.Failsafe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(loads) != 1 || destroyed {
		t.Fatalf("want one failsafe load and the boot table kept; loads %d, destroyed %v", len(loads), destroyed)
	}
	for _, want := range []string{
		`iifname "eth9" tcp dport 22 accept`,
		`iifname { "eth9" } udp sport 67 udp dport 68 accept`,
		`iifname { "eth9" } ip6 saddr fe80::/10 icmpv6 type { nd-router-solicit, nd-router-advert, nd-redirect } ip6 hoplimit 255 accept`,
	} {
		if !strings.Contains(loads[0], want) {
			t.Errorf("no %q in the failsafe:\n%s", want, loads[0])
		}
	}
	// No boot table: the failsafe loads, with no way in, and says so.
	boot, loads = false, nil
	err = f.Failsafe(context.Background())
	if err == nil || !strings.Contains(err.Error(), "only the console") || len(loads) != 1 || strings.Contains(loads[0], "tcp dport") {
		t.Fatalf("with no way in known at all: err %v, loads %q", err, loads)
	}
	// A running build compiled: its ways, and the boot table goes.
	boot, loads = true, nil
	f.compiled = &Desired{Failsafe: []string{`iifname { "t0" } meta nfproto ipv6 tcp dport { 2222 } accept`}}
	if err := f.Failsafe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(loads) != 1 || !strings.Contains(loads[0], "dport { 2222 }") || strings.Contains(loads[0], "eth9") || !destroyed {
		t.Fatalf("with a compiled build: loads %q, boot table destroyed %v", loads, destroyed)
	}
}

// bootTableWays takes TCP lines on a named interface only.
func TestBootTableWaysReadsOnlyTheTCPLinesOnAnInterface(t *testing.T) {
	ways, ifs := bootTableWays(bootListing + "\t\ttcp dport 22 accept\n\t\tiifname \"eth9\" udp dport 53 accept\n")
	if len(ways) != 1 || ways[0] != `iifname "eth9" tcp dport 22 accept` || len(ifs) != 1 || ifs[0] != `"eth9"` {
		t.Fatalf("ways %q, interfaces %q", ways, ifs)
	}
}

// The failsafe's ways are kept from a running build's compile only (A-4062): a candidate's compile (a dry
// run, a view) leaves what the failsafe would load. The control is the running compile, which keeps them.
func TestOnlyARunningBuildGivesTheFailsafeItsWays(t *testing.T) {
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	e := effectiveOf(t, map[string][]map[string]any{
		fwschema.ZonePath: {{"name": "MGMT", "interfaces": []string{"m0"}, "management": []string{"ssh"}}},
	})
	if _, err := f.Compile(e); err != nil {
		t.Fatal(err)
	}
	if f.compiled != nil {
		t.Fatalf("a candidate's compile gave the failsafe its ways: %q", f.compiled.Failsafe)
	}
	e.Running = true
	if _, err := f.Compile(e); err != nil {
		t.Fatal(err)
	}
	if f.compiled == nil || len(f.compiled.Failsafe) != 2 || !strings.Contains(f.compiled.Failsafe[1], `iifname { "m0" } meta nfproto ipv6`) {
		t.Fatalf("the running compile's ways are not kept, both families: %+v", f.compiled)
	}
}
