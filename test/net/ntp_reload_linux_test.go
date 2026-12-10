package nettest

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNTSSourceTrustedCertsReloads is T-NTP-5, the reload of a source's trusted-certs (A-1883): changing which
// certificate rows a source trusts rewrites its set's file and starts the source's key exchange again,
// and chronyd keeps its process and its chrony.conf. The upstream's certificate is signed by one CA.
// With the source trusting another, there are no cookies (the control); trusting the right one, there
// are; trusting the other again takes them away, which shows the trust is read again and not kept. On
// both families.
func TestNTSSourceTrustedCertsReloads(t *testing.T) {
	b := certBox(t, false)
	up := newDocHost(t, b, "up0", 2)
	b.Start()
	dir := tmpdir(t)
	ca, caKey := testCA(t, dir, "NTS Test CA")
	other, _ := testCA(t, dir, "Another CA")
	ntsUpstream(t, up, dir, ca, caKey)
	x := b.Begin()
	up.rows(x)
	caRow := x.Add("/system/certificate", obj{"name": "ntsca", "source": "imported", "certificate": read(t, ca), "trusted": true})
	otherRow := x.Add("/system/certificate", obj{"name": "otherca", "source": "imported", "certificate": read(t, other), "trusted": true})
	x.Set("/system/ntp/client", "", obj{"nosystemcert": true})
	x.Commit()
	ntpDir := filepath.Join(b.dir, "root", "ntp")
	pid := func() string { return strings.TrimSpace(read(t, filepath.Join(ntpDir, "chronyd", "chronyd.pid"))) }
	var src string
	for _, fam := range []struct{ name, addr string }{{"IPv6", up.addr6}, {"IPv4", up.addr4}} {
		fam := fam
		t.Run(fam.name, func(t *testing.T) {
			x := b.Begin()
			if src != "" {
				x.Del("/system/ntp/client/server", src)
			}
			src = x.Add("/system/ntp/client/server", obj{"address": fam.addr, "nts": true, "minpoll": -2, "maxpoll": 0, "trusted-certs": []string{otherRow}})
			x.Commit()
			time.Sleep(8 * time.Second)
			if a := b.authdata(fam.addr); ntsUp(a) {
				t.Fatalf("control: NTS came up trusting the wrong CA: %v", a)
			}
			confBefore, pidBefore := read(t, filepath.Join(ntpDir, "chrony.conf")), pid()
			if pidBefore == "" || !strings.Contains(confBefore, "ntstrustedcerts 1 ") {
				t.Fatalf("no chronyd or no set 1: pid %q\n%s", pidBefore, confBefore)
			}
			x = b.Begin()
			x.Set("/system/ntp/client/server", src, obj{"trusted-certs": []string{caRow}})
			x.Commit()
			certWait(t, 40*time.Second, "NTS cookies once the right CA is trusted", func() bool { return ntsUp(b.authdata(fam.addr)) },
				func() string { return b.chronyc("-n", "authdata") + "\n" + read(t, filepath.Join(ntpDir, "chronyd.log")) })
			if p := pid(); p != pidBefore {
				t.Errorf("chronyd was restarted: pid %s, then %s", pidBefore, p)
			}
			if c := read(t, filepath.Join(ntpDir, "chrony.conf")); c != confBefore {
				t.Errorf("chrony.conf changed:\n%s\n--\n%s", confBefore, c)
			}
			// And the other way: the trust is taken away and the cookies go with it.
			x = b.Begin()
			x.Set("/system/ntp/client/server", src, obj{"trusted-certs": []string{otherRow}})
			x.Commit()
			certWait(t, 40*time.Second, "no cookies once the CA is no longer trusted", func() bool { return !ntsUp(b.authdata(fam.addr)) },
				func() string { return b.chronyc("-n", "authdata") + "\n" + read(t, filepath.Join(ntpDir, "chronyd.log")) })
			if p := pid(); p != pidBefore {
				t.Errorf("chronyd was restarted by the second change: pid %s, then %s", pidBefore, p)
			}
			t.Logf("%s: chronyd pid %s throughout; authdata now %v", fam.name, pidBefore, fmt.Sprint(b.authdata(fam.addr)))
		})
	}
}

