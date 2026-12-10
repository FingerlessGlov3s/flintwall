//go:build linux

package nettest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The live check of the log reads' share and cancel (the pool is four calls, a user holds two). Through
// the real core and the real flintwall-logd, as two API-token users, from a host in a namespace, on both
// families. logd is stopped (SIGSTOP) so its reads hang and hold their slots, as a slow read does.
// Expected results come from the policy (a share of half the pool), not from the product: alice's third
// read waits for her others; bob's does not; a read whose client went away frees
// its slot at once, so alice's next read waits for logd and not for her other reads.
func TestLogReadsAreSharedByUserAndACancelFreesTheSlot(t *testing.T) {
	requireLab(t)
	b := newFWBox(t, "fw")
	sock, _ := startLogd(t, b)
	_ = sock
	os.Chmod(b.dir, 0o711)
	prog, err := os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "flintwall-web"))
	if err != nil {
		t.Fatalf("this needs flintwall-web in FLINTWALL_BIN: %v", err)
	}
	progPath := filepath.Join(b.dir, "flintwall-web")
	if err := os.WriteFile(progPath, prog, 0o755); err != nil {
		t.Fatal(err)
	}
	b.Args = append(b.Args, "--web-sock", filepath.Join(b.dir, "web.sock"), "--web-dir", filepath.Join(b.dir, "web"), "--web-binary", progPath,
		"--web-user", "988:988", "--reconcile-interval", "2s")
	h := addHost(t, b, "mgmt0", 2)
	b.Start()
	var alice, bob apiToken
	t.Cleanup(func() {
		if t.Failed() {
			for _, l := range strings.Split(b.Log(), "\n") {
				if strings.Contains(l, "request failed") {
					t.Logf("core: %.400s", l)
				}
			}
		}
	})
	x := b.Begin()
	h.addrRows(x)
	zone := x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"mgmt0"}, "management": []string{"ssh", "api"}})
	_ = zone
	x.Add("/system/user", obj{"name": "alice", "group": "full", "password": webPW, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
	x.Add("/system/user", obj{"name": "bob", "group": "full", "password": webPW, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
	mk := func(name, user string) apiToken {
		return addToken(x, obj{"name": name, "user": user, "scope": []string{"/:read"}, "allowed-from": []string{"10.0.0.0/8", "2001:db8::/32"}, "expires": "30d"})
	}
	alice, bob = mk("alice-t", "alice"), mk("bob-t", "bob")
	x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort})
	x.Commit()
	eventually(t, 60*time.Second, "the API service is running", func() bool { return b.Status("/system/service/api", "")["state"] == "running" })

	// logd's pid, found by the box's own socket path.
	out, _ := exec.Command("pgrep", "-f", "flintwall-logd.*"+b.dir).Output()
	pids := strings.Fields(string(out))
	if len(pids) != 1 {
		t.Fatalf("expected one logd for this box, found %v", pids)
	}
	var pid int
	fmt.Sscan(pids[0], &pid)

	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		url := webURL(h.gw(f), apiPort, "/rest/log?limit=5")
		type run struct {
			cmd  *exec.Cmd
			out  *strings.Builder
			at   time.Time
			took time.Duration
			done chan struct{}
		}
		start := func(ctx context.Context, token string) *run {
			r := &run{out: &strings.Builder{}, at: time.Now(), done: make(chan struct{})}
			r.cmd = exec.CommandContext(ctx, "ip", "netns", "exec", h.ns.Name, "curl", "-sk", "--max-time", "60", "-o", "/dev/stdout", "-w", "\n%{http_code}", "-H", "Authorization: Bearer "+token, url)
			r.cmd.Stdout = r.out
			if err := r.cmd.Start(); err != nil {
				t.Fatal(err)
			}
			go func() { r.cmd.Wait(); r.took = time.Since(r.at); close(r.done) }()
			return r
		}
		code := func(r *run) string {
			s := strings.TrimSpace(r.out.String())
			return s[strings.LastIndex(s, "\n")+1:]
		}
		// Control first: with logd running, both users are served.
		for _, tok := range []apiToken{alice, bob} {
			if c := bearer(h, f, "/rest/log?limit=5", tok.value); c != "200" {
				t.Fatalf("%s: control, a log read with logd running: %s", name, c)
			}
		}
		stopped := false
		resume := func() {
			if stopped {
				stopped = false
				syscall.Kill(pid, syscall.SIGCONT)
			}
		}
		defer resume()
		syscall.Kill(pid, syscall.SIGSTOP)
		stopped = true
		// Round 1, the share: logd answers nothing, so a read holds its slot until the client's 10 s
		// timeout (logd's own pool call timeout). alice's two reads hold her share of two. Her third,
		// started a second later, waits for one of them (about 10 s) and then spends its own 10 s at
		// logd: about 20 s. bob's, started at the same moment, reaches logd at once: about 10 s.
		r1, r2 := start(context.Background(), alice.value), start(context.Background(), alice.value)
		time.Sleep(time.Second)
		r3, rb := start(context.Background(), alice.value), start(context.Background(), bob.value)
		<-rb.done
		<-r3.done
		<-r1.done
		<-r2.done
		t.Logf("%s: share: bob took %v, alice's third took %v (her first two %v, %v); codes bob %s alice3 %s", name, rb.took.Round(time.Second), r3.took.Round(time.Second), r1.took.Round(time.Second), r2.took.Round(time.Second), code(rb), code(r3))
		if rb.took > 13*time.Second {
			t.Errorf("%s: bob, a second user, waited %v for alice's reads", name, rb.took)
		}
		// A-3890: alice's third read is refused after the share wait (5 s) with 429 and her name, and is
		// neither held for her others' 10 s nor sent to logd.
		if r3.took < 4*time.Second || r3.took > 9*time.Second {
			t.Errorf("%s: alice's third read took %v, want the share wait of about 5 s", name, r3.took)
		}
		if code(r3) != "429" || !strings.Contains(r3.out.String(), "E-LOG-11") || !strings.Contains(r3.out.String(), "alice") {
			t.Errorf("%s: alice's third read answered %q, want 429 E-LOG-11 naming alice", name, r3.out.String())
		}
		// Not an internal error: logd not answering is unavailable, 503, E-LOG-9 (bob, and alice's first two).
		for who, r := range map[string]*run{"bob": rb, "alice first": r1, "alice second": r2} {
			if code(r) != "503" || !strings.Contains(r.out.String(), "E-LOG-9") {
				t.Errorf("%s: %s with logd stopped answered %q, want 503 E-LOG-9", name, who, r.out.String())
			}
		}
		// Round 2, the cancel: the same two reads, then one of them is cancelled by its client going
		// away. The slot is free at once, so alice's next read does not wait for her other read and
		// takes only its own 10 s at logd, where without the cancel it would take about 20 s.
		ctx, cancel := context.WithCancel(context.Background())
		q1, q2 := start(ctx, alice.value), start(context.Background(), alice.value)
		time.Sleep(time.Second)
		cancel()
		<-q1.done
		time.Sleep(500 * time.Millisecond)
		q3 := start(context.Background(), alice.value)
		<-q3.done
		<-q2.done
		t.Logf("%s: cancel: alice's read after the cancel took %v (code %s)", name, q3.took.Round(time.Second), code(q3))
		if q3.took > 13*time.Second {
			t.Errorf("%s: after a cancelled read, alice's next read took %v: the slot was not freed at once", name, q3.took)
		}
		resume()
		// logd runs again: both users are served, so nothing was left held.
		time.Sleep(time.Second)
		for _, tok := range []apiToken{alice, bob} {
			if c := bearer(h, f, "/rest/log?limit=5", tok.value); c != "200" {
				t.Errorf("%s: a log read after logd resumed: %s", name, c)
			}
		}
	}
}
