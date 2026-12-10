//go:build linux

package nettest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A-201 on the kernel: /ip/settings/interface stable-secret. IPv6 only, as the setting is. The
// secret goes from the store to the kernel, which is read back as root from its own file, and the
// link-local address is made from it at once, beside a control interface with none. The address is
// the same after the daemon restarts and after the interface is made again, as a reboot does, and
// differs with another secret. The value is in no reply, log, history, export or file.
func TestStableSecret(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "sst0", peer, "ssq0")
	veth(t, b.NS, "sst1", peer, "ssq1")
	const mac = "02:00:00:00:5e:c0"
	b.NS.IP("link", "set", "sst0", "down")
	b.NS.IP("link", "set", "sst0", "address", mac)
	b.NS.IP("link", "set", "sst0", "up")
	b.NS.IP("link", "set", "sst1", "up")
	b.Start()
	const s1, s1Kernel = "2001:db8:5ec::1", "2001:0db8:05ec:0000:0000:0000:0000:0001"
	const s2, s2Kernel = "2001:db8:5ec::2", "2001:0db8:05ec:0000:0000:0000:0000:0002"
	secretFile := func(n string) string {
		out, err := b.NS.Try("cat", "/proc/sys/net/ipv6/conf/"+n+"/stable_secret")
		if err != nil {
			return "none" // the kernel answers EIO until one is written
		}
		return strings.TrimSpace(out)
	}
	eui := eui64LinkLocal(b.NS, "sst0")
	ctlEUI := eui64LinkLocal(b.NS, "sst1")
	if !waitFor(3e9, func() bool { return hasAddr(b.NS, "sst0", eui) && hasAddr(b.NS, "sst1", ctlEUI) }) {
		t.Fatalf("the EUI-64 link-locals %s and %s aren't there to start with: %s", eui, ctlEUI, b.NS.IP("-6", "-br", "addr"))
	}
	if secretFile("sst0") != "none" || secretFile("sst1") != "none" {
		t.Fatal("a stable secret is there before one was asked for, so nothing below can fail")
	}
	// The one link-local address the kernel made, which a secret replaces.
	only := func(n string) string {
		t.Helper()
		lls := linkLocals(b.NS, n)
		if len(lls) != 1 {
			t.Fatalf("%s has link-locals %v, not one", n, lls)
		}
		return strings.SplitN(lls[0], "/", 2)[0]
	}

	x := b.Begin()
	sel := x.Add("/ipv6/settings/interface", obj{"interface": "sst0", "stable-secret": s1})
	x.Add("/ip/settings/interface", obj{"interface": "sst1"})
	rep := x.Commit()
	if got := secretFile("sst0"); got != s1Kernel {
		t.Fatalf("the kernel's stable_secret is %q, not the one that was typed", got)
	}
	if got := b.NS.Sysctl("net.ipv6.conf.sst0.addr_gen_mode"); got != "2" {
		t.Errorf("with the secret written, addr_gen_mode is %s, not stable-privacy's 2", got)
	}
	if !waitFor(3e9, func() bool { return len(linkLocals(b.NS, "sst0")) == 1 && !hasAddr(b.NS, "sst0", eui) }) {
		t.Fatalf("no link-local made from the secret in place of the EUI-64 one: %s\nplan: %+v\nlog: %s", b.NS.IP("-6", "addr", "show", "dev", "sst0"), rep.Plan, b.Log())
	}
	ll1 := only("sst0")
	if !strings.Contains(b.NS.IP("-6", "addr", "show", "dev", "sst0"), "stable-privacy") {
		t.Errorf("the kernel doesn't mark %s stable-privacy", ll1)
	}
	// The control: no secret, so its EUI-64 address and its mode stay.
	if secretFile("sst1") != "none" || only("sst1") != ctlEUI || b.NS.Sysctl("net.ipv6.conf.sst1.addr_gen_mode") != "0" {
		t.Errorf("the control interface changed: secret %s, link-local %s", secretFile("sst1"), only("sst1"))
	}
	if st := b.Status("/ip/settings/interface", sel)["stable-secret-state"]; st != "set" {
		t.Errorf("stable-secret-state %v, not set", st)
	}

	// The daemon restarts: the kernel holds the secret on record, so nothing's written, and the
	// address stays.
	b.Stop()
	b.Start()
	y := b.Begin()
	y.Set("/ip/settings/interface", sel, obj{"comment": "after restart"})
	if r := y.Commit(); r.Touches("ipsettings") {
		t.Errorf("after a restart, an unrelated commit wrote settings: %s", r)
	}
	if got := only("sst0"); got != ll1 {
		t.Errorf("after a restart the link-local is %s, not %s", got, ll1)
	}
	// The interface goes and comes back with the same address, as after a reboot: the kernel
	// makes the EUI-64 one when it comes up, with no secret, and Flintwall's puts the same back.
	b.NS.IP("link", "del", "sst0")
	veth(t, b.NS, "sst0", peer, "ssq0")
	b.NS.IP("link", "set", "sst0", "down")
	b.NS.IP("link", "set", "sst0", "address", mac)
	b.NS.IP("link", "set", "sst0", "up")
	eventually(t, 40e9, "the secret back on a new sst0", func() bool { return secretFile("sst0") == s1Kernel })
	eventually(t, 5e9, "the same link-local on a new sst0", func() bool {
		lls := linkLocals(b.NS, "sst0")
		return len(lls) == 1 && strings.HasPrefix(lls[0], ll1+"/")
	})

	// Another secret, another address.
	z := b.Begin()
	z.Set("/ipv6/settings/interface", sel, obj{"stable-secret": s2})
	z.Commit()
	if got := secretFile("sst0"); got != s2Kernel {
		t.Fatalf("the kernel's stable_secret is %q after the change", got)
	}
	eventually(t, 3e9, "a link-local from the second secret", func() bool {
		lls := linkLocals(b.NS, "sst0")
		return len(lls) == 1 && !strings.HasPrefix(lls[0], ll1+"/") && !hasAddr(b.NS, "sst0", eui)
	})
	ll2 := only("sst0")

	// Changed from a shell, it's drift, named without either value, and put back.
	b.NS.Run("sh", "-c", "echo 2001:db8:5ec::9 > /proc/sys/net/ipv6/conf/sst0/stable_secret")
	if st := b.Status("/ip/settings/interface", sel)["stable-secret-state"]; st != "different" {
		t.Errorf("with another secret in the kernel, stable-secret-state is %v", st)
	}
	w := b.Begin()
	w.Set("/ip/settings/interface", sel, obj{"comment": "put back"})
	w.Commit()
	if got := secretFile("sst0"); got != s2Kernel {
		t.Errorf("the secret from the shell wasn't put back: the kernel has %q", got)
	}
	if got := only("sst0"); got != ll2 {
		t.Errorf("after the secret was put back the link-local is %s, not %s", got, ll2)
	}

	// Nothing of any secret shows anywhere.
	for _, v := range []string{s1, s2, s1Kernel, s2Kernel, "2001:db8:5ec::9", "2001:0db8:05ec:0000:0000:0000:0000:0009", "20010db805ec"} {
		for _, s := range []string{"/rest/ip/settings/interface", "/rest/ip/settings/interface/" + sel + "/status", "/rest/history", "/rest/audit",
			"/rest/export?format=json", "/rest/export", "/rest/system/drift", "/rest/ip/settings/interface?view=effective", "/rest/alarm"} {
			if _, d := b.do("GET", s, "", nil); strings.Contains(string(d), v) {
				t.Errorf("%s holds a stable secret", s)
			}
		}
		if strings.Contains(b.Log(), v) || strings.Contains(rep.String(), v) {
			t.Errorf("the log or a commit's report holds a stable secret")
		}
		filepath.Walk(filepath.Join(b.dir, "root"), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				if c, _ := os.ReadFile(p); strings.Contains(string(c), v) {
					t.Errorf("%s holds a stable secret in the clear", p)
				}
			}
			return nil
		})
	}

	// Taken out: the kernel keeps the secret, which it can't forget, the mode goes back to what it
	// was, and the EUI-64 address comes back.
	v := b.Begin()
	v.Set("/ipv6/settings/interface", sel, obj{"stable-secret": nil})
	out := v.Commit()
	if got := b.NS.Sysctl("net.ipv6.conf.sst0.addr_gen_mode"); got != "0" {
		t.Errorf("with the secret taken out, addr_gen_mode is %s, not the 0 from before", got)
	}
	if !waitFor(3e9, func() bool { return len(linkLocals(b.NS, "sst0")) == 1 && hasAddr(b.NS, "sst0", eui) }) {
		t.Errorf("the EUI-64 link-local %s isn't back, alone: %v\nplan: %+v", eui, linkLocals(b.NS, "sst0"), out.Plan)
	}
	if st := b.Status("/ip/settings/interface", sel)["stable-secret-state"]; st != "kept" {
		t.Errorf("with the secret taken out and still in the kernel, stable-secret-state is %v", st)
	}
}

// waitFor polls until f holds, and says whether it did in time.
func waitFor(d time.Duration, f func() bool) bool {
	for start := time.Now(); time.Since(start) < d; time.Sleep(25 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return f()
}
