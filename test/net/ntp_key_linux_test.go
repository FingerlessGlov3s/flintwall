package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// keyedUpstream is a chronyd in a namespace that serves its local clock at stratum 3 and answers a
// client that signs with the key it is given (one line of its own key file: number, type, secret), and
// nobody else's: the upstream of a symmetric key, written with chrony's own file, not the product's.
func keyedUpstream(t *testing.T, h *docHost, dir string, id int, typ, secret string) {
	t.Helper()
	d := filepath.Join(dir, "kup-"+h.addr4)
	os.Mkdir(d, 0o750)
	exec.Command("chown", "chrony:chrony", d).Run()
	keys := write(t, filepath.Join(d, "keys"), fmt.Sprintf("%d %s %s\n", id, typ, secret))
	exec.Command("chown", "chrony", keys).Run()
	os.Chmod(keys, 0o400)
	conf := fmt.Sprintf("pidfile %s/pid\nbindcmdaddress %s/sock\ncmdport 0\nlocal stratum 3\nallow all\ndriftfile %s/drift\nkeyfile %s\n", d, d, d, keys)
	write(t, filepath.Join(d, "chrony.conf"), conf)
	h.ns.Run("chronyd", "-x", "-l", filepath.Join(d, "log"), "-f", filepath.Join(d, "chrony.conf"))
	if !eventually2(5*time.Second, func() bool { _, err := os.Stat(filepath.Join(d, "sock")); return err == nil }) {
		t.Fatalf("the keyed upstream didn't start: %s", read(t, filepath.Join(d, "log")))
	}
	t.Cleanup(func() {
		if pid, err := os.ReadFile(filepath.Join(d, "pid")); err == nil {
			var p int
			fmt.Sscan(string(pid), &p)
			syscall.Kill(p, syscall.SIGTERM)
		}
	})
}

// sourceRow is chronyc's sources line for an address: state letter, stratum, poll, reach (octal).
func (b *Box) sourceRow(addr string) []string {
	for _, l := range strings.Split(b.chronyc("-n", "sources"), "\n") {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) >= 7 && f[2] == addr {
			return f
		}
	}
	return nil
}

// answers says whether the box has had an answer it accepted from a source: the reach register isn't 0.
func answers(f []string) bool { return len(f) >= 7 && f[5] != "0" }

// TestNTPSourceSymmetricKey: a source with a key-id, a key-type and a key (the secret) is authenticated
// against an upstream that has the same key. With a wrong secret the control holds: the upstream's
// answers are signed with another key and the box never accepts one (reach stays 0), though chronyc
// authdata names the key. With the right one the box takes answers (reach rises), authdata says SK with
// the number, the source's status says the key, the secret is in no file the core keeps, no log and no
// row, the key file is mode 0400 and owned by chronyd's user, and the change is a rekey: chronyd keeps
// its process and its chrony.conf. A key with nts is refused. Taking the last key away removes the key
// file. On IPv6 and on IPv4.
func TestNTPSourceSymmetricKey(t *testing.T) {
	const good, bad = "ntp-key-lab-9f3a7c", "ntp-key-wrong-1b2c4d"
	b := certBox(t, false)
	up := newDocHost(t, b, "up0", 2)
	b.Start()
	dir := tmpdir(t)
	keyedUpstream(t, up, dir, 11, "SHA256", good)
	x := b.Begin()
	up.rows(x)
	x.Commit()
	ntpDir := filepath.Join(b.dir, "root", "ntp")
	keyFile := filepath.Join(b.dir, "run-ntp", "ntp.keys")
	pid := func() string { return strings.TrimSpace(read(t, filepath.Join(ntpDir, "chronyd", "chronyd.pid"))) }
	var src string
	var pidBefore, confBefore string
	for i, fam := range []struct{ name, addr string }{{"IPv6", up.addr6}, {"IPv4", up.addr4}} {
		fam := fam
		t.Run(fam.name, func(t *testing.T) {
			x := b.Begin()
			if src != "" {
				x.Del("/system/ntp/client/server", src)
			}
			// The control first: the wrong secret under the right number.
			src = x.Add("/system/ntp/client/server", obj{"address": fam.addr, "key-id": 11, "key-type": "SHA256", "key": bad, "minpoll": -2, "maxpoll": 0})
			x.Commit()
			time.Sleep(6 * time.Second)
			if f := b.sourceRow(fam.addr); f == nil || answers(f) {
				t.Fatalf("control: the box took answers from an upstream it shares no secret with: %v\n%s", f, read(t, filepath.Join(ntpDir, "chrony.conf")))
			}
			if a := b.authdata(fam.addr); len(a) < 3 || a[1] != "SK" || a[2] != "11" {
				t.Fatalf("authdata for the keyed source: %v", a)
			}
			if i == 0 {
				pidBefore, confBefore = pid(), read(t, filepath.Join(ntpDir, "chrony.conf"))
				if !strings.Contains(confBefore, "keyfile "+keyFile) {
					t.Fatalf("chrony.conf names no key file:\n%s", confBefore)
				}
			}
			// The right secret: a rekey, with chronyd kept.
			x = b.Begin()
			x.Set("/system/ntp/client/server", src, obj{"key": good})
			x.Commit()
			certWait(t, 40*time.Second, "answers once the secret is the upstream's", func() bool { return answers(b.sourceRow(fam.addr)) },
				func() string { return b.chronyc("-n", "sources") + "\n" + b.chronyc("-n", "authdata") + "\n" + read(t, filepath.Join(ntpDir, "chronyd.log")) })
			if a := b.authdata(fam.addr); len(a) < 3 || a[1] != "SK" || a[2] != "11" {
				t.Errorf("authdata with the right secret: %v", a)
			}
			if i == 0 {
				if p := pid(); p != pidBefore {
					t.Errorf("chronyd was restarted by a change of the secret: pid %s, then %s", pidBefore, p)
				}
				if c := read(t, filepath.Join(ntpDir, "chrony.conf")); c != confBefore {
					t.Errorf("chrony.conf changed with the secret:\n%s\n--\n%s", confBefore, c)
				}
			}
			// What the box says: the status names the key; the row, the log and the files never hold the secret.
			var st obj
			eventually(t, 10*time.Second, "the status to say the key", func() bool {
				st = b.Status("/system/ntp/client/server", src)
				return strings.Contains(fmt.Sprint(st["authentication"]), "symmetric key 11 (SHA256")
			})
			rowJSON, _ := json.Marshal(b.Get("/rest/system/ntp/client/server/" + src))
			for _, s := range []string{good, bad} {
				if strings.Contains(string(rowJSON), s) || strings.Contains(b.Log(), s) || b.onDisk(s) {
					t.Errorf("a secret is in the row, the log or a file the core keeps")
				}
			}
			fi, err := os.Stat(keyFile)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o400 {
				t.Errorf("the key file's mode is %v", fi.Mode().Perm())
			}
			if out, _ := exec.Command("stat", "-c", "%U", keyFile).Output(); strings.TrimSpace(string(out)) != "chrony" {
				t.Errorf("the key file's owner is %q", out)
			}
			if body := read(t, keyFile); !strings.Contains(body, "11 SHA256 "+good) || strings.Contains(body, bad) {
				t.Errorf("the key file holds %q", body)
			}
		})
	}
	// A key and nts on one source is refused, and the same row with no nts is the positive control.
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "nts.example.org", "nts": true, "key-id": 12, "key": good})
	if r := x.commitAcked(); r.Status != "rejected" || !strings.Contains(r.raw, "E-NTP-10") {
		t.Errorf("a source with nts and a key: %s", r.raw)
	}
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "nts.example.org", "key-id": 12, "key": good, "disabled": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Errorf("control: the same source with no nts: %s", r.raw)
	}
	// An AES key has the length its type needs (chronyd 4.8 says "Invalid length" and leaves the source
	// with no key otherwise): refused with E-NTP-13, and the right length is the positive control.
	for _, c := range []struct{ typ, key string }{{"AES128", good}, {"AES256", "0123456789abcdef"}, {"AES128", "HEX:0011"}} {
		x = b.Begin()
		x.Add("/system/ntp/client/server", obj{"address": "aes.example.org", "key-id": 13, "key-type": c.typ, "key": c.key, "disabled": true})
		if r := x.commitAcked(); r.Status != "rejected" || !strings.Contains(r.raw, "E-NTP-13") || strings.Contains(r.raw, c.key) {
			t.Errorf("%s with a key of the wrong length: %s", c.typ, r.raw)
		}
	}
	x = b.Begin()
	x.Add("/system/ntp/client/server", obj{"address": "aes.example.org", "key-id": 13, "key-type": "AES128", "key": "0123456789abcdef", "disabled": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Errorf("control: AES128 with 16 bytes: %s", r.raw)
	}
	// With the last keyed source gone, the key file goes, with a restart that takes the line from the config.
	x = b.Begin()
	x.Del("/system/ntp/client/server", src)
	x.Commit()
	if !eventually2(20*time.Second, func() bool { _, err := os.Stat(keyFile); return err != nil }) {
		t.Errorf("the key file stays with no keyed source")
	}
}
