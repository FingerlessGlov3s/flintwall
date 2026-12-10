package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// / A-73: if the bootstrap firewall won't load, no interface is started, the management port
// included, and the core isn't started. net-apply and core-prepare are run as they are, with their
// absolute paths pointed into a temp directory and fake nft, ip, sysctl and dhcpcd on the PATH. The
// expected results are written here, not read from the scripts: an interface is up only if `ip link set
// <name> up` ran, and the table is the one whose text names the port.

type netApplyBox struct {
	t     *testing.T
	dir   string
	sh    string
	calls string // the fakes' log
}

func newNetApplyBox(t *testing.T, iface string) *netApplyBox {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	d := t.TempDir()
	b := &netApplyBox{t: t, dir: d, sh: sh, calls: filepath.Join(d, "calls.log")}
	for _, p := range []string{"bin", "run", "sys/" + iface, "cfg/bootstrap", "etc"} {
		if err := os.MkdirAll(filepath.Join(d, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b.write("sys/"+iface+"/.keep", "")
	nftIn, err := os.ReadFile("../overlay/etc/flintwall/bootstrap.nft.in")
	if err != nil {
		t.Fatal(err)
	}
	b.write("etc/bootstrap.nft.in", string(nftIn))
	b.write("common", "fwlog() { echo \"$*\" >>"+b.slash("alarms.log")+"; }\n")
	// nft fails the first FAIL_NFT times it is asked to load a file, and records every call.
	b.write("bin/nft", "#!/bin/sh\necho \"nft $*\" >>"+b.slash("calls.log")+"\n"+
		"[ \"$1\" = -f ] && cp \"$2\" "+b.slash("loaded.nft")+"\n"+
		"n=$(cat "+b.slash("nftcount")+" 2>/dev/null || echo 0); echo $((n+1)) >"+b.slash("nftcount")+"\n"+
		"if [ \"$n\" -lt \"${FAIL_NFT:-0}\" ]; then echo 'Error: nf_tables not available' >&2; exit 1; fi\nexit 0\n")
	for _, c := range []string{"ip", "sysctl", "dhcpcd"} {
		b.write("bin/"+c, "#!/bin/sh\necho \""+c+" $*\" >>"+b.slash("calls.log")+"\nexit 0\n")
	}
	b.write("bin/sleep", "#!/bin/sh\nexit 0\n")
	for _, c := range []string{"nft", "ip", "sysctl", "dhcpcd", "sleep"} {
		_ = os.Chmod(filepath.Join(d, "bin", c), 0o755)
	}
	return b
}

func (b *netApplyBox) slash(p string) string { return filepath.ToSlash(filepath.Join(b.dir, p)) }
func (b *netApplyBox) write(p, s string) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.dir, p), []byte(s), 0o755); err != nil {
		b.t.Fatal(err)
	}
}
func (b *netApplyBox) read(p string) string {
	data, _ := os.ReadFile(filepath.Join(b.dir, p))
	return string(data)
}

// script returns an overlay script with its absolute paths moved into the temp directory.
func (b *netApplyBox) script(name string) string {
	src, err := os.ReadFile("../overlay/usr/libexec/flintwall/" + name)
	if err != nil {
		b.t.Fatal(err)
	}
	r := strings.NewReplacer(
		". /usr/libexec/flintwall/common", ". "+b.slash("common"),
		"/etc/flintwall/bootstrap.nft.in", b.slash("etc/bootstrap.nft.in"),
		"/run/flintwall", b.slash("run"),
		"/run/resolv.conf", b.slash("run/resolv.conf"),
		"/sys/class/net", b.slash("sys"),
		"/config/bootstrap", b.slash("cfg/bootstrap"),
		"/config/config/commits", b.slash("cfg/commits"),
		"/config/auth", b.slash("cfg/auth"),
	)
	p := filepath.Join(b.dir, name)
	if err := os.WriteFile(p, []byte(r.Replace(string(src))), 0o755); err != nil {
		b.t.Fatal(err)
	}
	return p
}

func (b *netApplyBox) run(script string, failNft int, args ...string) int {
	b.t.Helper()
	_ = os.Remove(filepath.Join(b.dir, "nftcount"))
	cmd := exec.Command(b.sh, append([]string{b.script(script)}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+b.slash("bin")+string(os.PathListSeparator)+os.Getenv("PATH"), "FAIL_NFT="+string(rune('0'+failNft)))
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	} else if err != nil {
		b.t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return 0
}

func conf(ipv4, ipv6, port string) string {
	return "MGMT_PORT=name:" + port + "\nMGMT_IPV4=" + ipv4 + "\nMGMT_GATEWAY4=192.0.2.1\nMGMT_IPV6=" + ipv6 + "\nMGMT_GATEWAY6=2001:db8::1\nDNS=192.0.2.53\n"
}

func TestNetApplyStartsNothingWhenTheBootstrapFirewallWontLoad(t *testing.T) {
	for _, fam := range []struct{ name, v4, v6 string }{
		{"IPv4", "192.0.2.10/24", "none"},
		{"IPv6", "none", "2001:db8::10/64"},
		{"dhcp", "dhcp", "dhcp"},
	} {
		t.Run(fam.name, func(t *testing.T) {
			// The control: a table that loads brings the port up, so a pass below can't be a script
			// that never starts anything.
			ok := newNetApplyBox(t, "eth1")
			ok.write("cfg/bootstrap/net.conf", conf(fam.v4, fam.v6, "eth1"))
			if rc := ok.run("net-apply", 0, ok.slash("cfg/bootstrap/net.conf")); rc != 0 {
				t.Fatalf("control: net-apply exit %d, calls:\n%s", rc, ok.read("calls.log"))
			}
			if !strings.Contains(ok.read("calls.log"), "ip link set eth1 up") {
				t.Errorf("control: the port wasn't brought up:\n%s", ok.read("calls.log"))
			}
			if !strings.Contains(ok.read("loaded.nft"), `iifname "eth1" tcp dport 22 accept`) {
				t.Errorf("control: the table loaded wasn't for eth1:\n%s", ok.read("loaded.nft"))
			}
			if _, err := os.Stat(filepath.Join(ok.dir, "run/bootstrap-failed")); err == nil {
				t.Errorf("control: a marker of failure with a table that loaded")
			}
			// And the core is let start (core-prepare has a first config already, so it's the marker
			// alone that would hold it).
			ok.write("cfg/bootstrap/first-config.json", "{}")
			if rc := ok.run("core-prepare", 0); rc != 0 {
				t.Errorf("control: core-prepare held the core back with a table loaded: %d", rc)
			}

			// A table that won't load, twice (the retry as well).
			b := newNetApplyBox(t, "eth1")
			b.write("cfg/bootstrap/net.conf", conf(fam.v4, fam.v6, "eth1"))
			if rc := b.run("net-apply", 2, b.slash("cfg/bootstrap/net.conf")); rc == 0 {
				t.Errorf("net-apply reported success with no firewall")
			}
			// Not one command that starts, addresses, routes or configures anything.
			for _, c := range []string{"ip ", "sysctl", "dhcpcd"} {
				if strings.Contains(b.read("calls.log"), c) {
					t.Errorf("%q ran with no firewall loaded:\n%s", c, b.read("calls.log"))
				}
			}
			if !strings.Contains(b.read("alarms.log"), "ALARM: the bootstrap firewall did not load") ||
				!strings.Contains(b.read("alarms.log"), "no interface was started") {
				t.Errorf("no alarm saying so: %q", b.read("alarms.log"))
			}
			if _, err := os.Stat(filepath.Join(b.dir, "run/bootstrap-failed")); err != nil {
				t.Errorf("no marker for the core to read: %v", err)
			}
			// The core isn't started: even with a first config, which is what lets it through otherwise.
			b.write("cfg/bootstrap/first-config.json", "{}")
			if rc := b.run("core-prepare", 0); rc == 0 {
				t.Errorf("core-prepare let the core start with no interface firewall")
			}
			if !strings.Contains(b.read("alarms.log"), "ALARM: the core isn't started") {
				t.Errorf("core-prepare said nothing: %q", b.read("alarms.log"))
			}
		})
	}
}

// A module still loading is the usual reason for one failure: the retry gets through.
func TestNetApplyRetriesTheBootstrapFirewallOnce(t *testing.T) {
	b := newNetApplyBox(t, "eth1")
	b.write("cfg/bootstrap/net.conf", conf("192.0.2.10/24", "2001:db8::10/64", "eth1"))
	if rc := b.run("net-apply", 1, b.slash("cfg/bootstrap/net.conf")); rc != 0 {
		t.Fatalf("exit %d:\n%s", rc, b.read("calls.log"))
	}
	for _, want := range []string{"ip link set eth1 up", "ip addr replace 192.0.2.10/24 broadcast + dev eth1", "ip -6 addr replace 2001:db8::10/64 dev eth1 nodad"} {
		if !strings.Contains(b.read("calls.log"), want) {
			t.Errorf("%q didn't run:\n%s", want, b.read("calls.log"))
		}
	}
	if n := strings.Count(b.read("calls.log"), "nft -f"); n != 2 {
		t.Errorf("nft loads: %d, want 2", n)
	}
}

// An interface name may hold &, which sed's replacement reads as the match.
func TestNetApplyEscapesTheInterfaceNameForSed(t *testing.T) {
	b := newNetApplyBox(t, "a&b")
	b.write("cfg/bootstrap/net.conf", conf("192.0.2.10/24", "none", "a&b"))
	if rc := b.run("net-apply", 0, b.slash("cfg/bootstrap/net.conf")); rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	got := b.read("loaded.nft")
	if !strings.Contains(got, `iifname "a&b" tcp dport 22 accept`) || strings.Contains(got, "@IF@") {
		t.Errorf("the name was mangled:\n%s", got)
	}
}

// A-5131, A-5133 (T-MGMT-1): the boot's defaults carry protocol 243, so the core can take them away with
// management-from=config and tell them from anyone's own route, and the IPv4 address has broadcast +, as an
// /ip/address row's broadcast=auto has it. An ip that refuses either word still gets the address and the
// route in their plain form, with no alarm: the management port must come up whatever this ip takes.
func TestNetApplyTagsTheBootDefaults(t *testing.T) {
	b := newNetApplyBox(t, "eth1")
	b.write("cfg/bootstrap/net.conf", conf("192.0.2.10/24", "2001:db8::10/64", "eth1"))
	if rc := b.run("net-apply", 0, b.slash("cfg/bootstrap/net.conf")); rc != 0 {
		t.Fatalf("exit %d:\n%s", rc, b.read("calls.log"))
	}
	calls := b.read("calls.log")
	for _, want := range []string{
		"ip addr replace 192.0.2.10/24 broadcast + dev eth1",
		"ip route replace default via 192.0.2.1 dev eth1 proto 243",
		"ip -6 route replace default via 2001:db8::1 dev eth1 proto 243",
	} {
		if !strings.Contains(calls, want+"\n") {
			t.Errorf("%q didn't run:\n%s", want, calls)
		}
	}
	// The control: with an ip that takes the words, the plain forms never run.
	for _, not := range []string{"ip route replace default via 192.0.2.1 dev eth1\n", "ip -6 route replace default via 2001:db8::1 dev eth1\n", "ip addr replace 192.0.2.10/24 dev eth1\n"} {
		if strings.Contains(calls, not) {
			t.Errorf("the plain form ran although the tagged one worked: %q", not)
		}
	}

	// An ip that refuses proto and broadcast.
	old := newNetApplyBox(t, "eth1")
	old.write("cfg/bootstrap/net.conf", conf("192.0.2.10/24", "2001:db8::10/64", "eth1"))
	old.write("bin/ip", "#!/bin/sh\necho \"ip $*\" >>"+old.slash("calls.log")+"\ncase \"$*\" in *proto*|*broadcast*) exit 1 ;; esac\nexit 0\n")
	if rc := old.run("net-apply", 0, old.slash("cfg/bootstrap/net.conf")); rc != 0 {
		t.Fatalf("an older ip: exit %d:\n%s", rc, old.read("calls.log"))
	}
	calls = old.read("calls.log")
	for _, want := range []string{"ip addr replace 192.0.2.10/24 dev eth1\n", "ip route replace default via 192.0.2.1 dev eth1\n", "ip -6 route replace default via 2001:db8::1 dev eth1\n"} {
		if !strings.Contains(calls, want) {
			t.Errorf("an older ip: the plain form %q didn't run:\n%s", want, calls)
		}
	}
	if a := old.read("alarms.log"); strings.Contains(a, "ALARM") {
		t.Errorf("an older ip: an alarm although the plain forms worked: %q", a)
	}
}
