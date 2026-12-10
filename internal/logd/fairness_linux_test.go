//go:build linux

package logd

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// T-LOGD-FAIR-1 (A-3974, A-4280): two users' reads of a large disk action through the core's client, as two web
// log windows and a third make them. alice keeps two reads going in a loop; bob reads one at a time. The policy,
// written apart from the code: one disk search runs at a time, and a free turn goes to a waiting reader who is not
// the one that had it last, so bob's read waits for at most the search running when it came, and is never refused
// while a search takes well under logd's 5 s wait; alice, whose second read waits behind bob's, is never starved
// either. The control is the same run against a logd without the turn by asker (LOGD_BINARY_BEFORE, master's
// binary, when given): there bob's reads wait longer, and some are refused.
func TestTwoUsersShareTheDiskSearch(t *testing.T) {
	needRoot(t)
	run := func(t *testing.T, bin string) (bobWorst, aliceWorst, search time.Duration, bob, bobRefused, alice, aliceRefused int) {
		dir, err := os.MkdirTemp("/tmp", "logd-fair-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		os.Chmod(dir, 0o755)
		now := time.Now()
		writeLogFiles(t, filepath.Join(dir, "var"), 3, 32<<20, now.Add(-48*time.Hour), now.Add(-time.Minute))
		sock := filepath.Join(dir, "logd.sock")
		cmd := exec.Command(bin, "-user", "64999:64999", "-state-dir", filepath.Join(dir, "state"), "-log-dir", filepath.Join(dir, "var"),
			"-socket", sock, "-dev-log", filepath.Join(dir, "log"), "-kmsg=")
		out := &strings.Builder{}
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			cmd.Process.Signal(syscall.SIGTERM)
			cmd.Wait()
			if t.Failed() {
				t.Logf("logd said:\n%.4000s", out)
			}
		}()
		waitFor(t, "the control socket", 5*time.Second, func() bool { _, err := os.Stat(sock); return err == nil })
		cl := NewClient(sock)
		cl.Timeout = time.Minute
		defer cl.Close()
		cfg := Config{NflogGroup: -1, Revision: 3,
			Actions: []Action{{Name: "disk", Target: "disk", DiskFileName: "log", DiskMaxSize: 64 << 20, DiskFileCount: 5}},
			Rules:   []Rule{{ID: "r", Severity: Debug, Action: "disk", Facility: -1}}}
		if _, err := cl.SetConfig(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		never := Filter{Actions: []string{"disk"}, Text: "no-such-text-anywhere", Limit: 10}
		// One search alone, for its length: the policy holds while it is well under the 5 s wait.
		start := time.Now()
		if _, err := cl.Read(WithUser(context.Background(), "alice"), never); err != nil {
			t.Fatal(err)
		}
		search = time.Since(start)
		if search > 2*time.Second || search < 50*time.Millisecond {
			t.Fatalf("one search took %v: the files are not sized for this check (want 50 ms to 2 s)", search)
		}
		var mu sync.Mutex
		end := time.Now().Add(30 * time.Second)
		reader := func(user string, worst *time.Duration, n, refused *int) {
			c := NewClient(sock)
			c.Timeout = time.Minute
			defer c.Close()
			for time.Now().Before(end) {
				t0 := time.Now()
				_, err := c.Read(WithUser(context.Background(), user), never)
				took := time.Since(t0)
				mu.Lock()
				*n++
				if err != nil {
					if !strings.HasPrefix(err.Error(), "busy: ") {
						t.Errorf("%s's read: %v", user, err)
					}
					*refused++
				} else if took > *worst {
					*worst = took
				}
				mu.Unlock()
			}
		}
		var wg sync.WaitGroup
		for _, who := range []string{"alice", "alice", "bob"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if who == "bob" {
					time.Sleep(search / 3)
					reader("bob", &bobWorst, &bob, &bobRefused)
				} else {
					reader("alice", &aliceWorst, &alice, &aliceRefused)
				}
			}()
		}
		wg.Wait()
		return
	}
	bin := logdBinary(t)
	bobWorst, aliceWorst, search, bob, bobRefused, alice, aliceRefused := run(t, bin)
	t.Logf("RESULT turn by asker: one search %v; bob %d reads, %d refused, the longest served %v; alice %d reads, %d refused, the longest %v",
		search.Round(time.Millisecond), bob, bobRefused, bobWorst.Round(time.Millisecond), alice, aliceRefused, aliceWorst.Round(time.Millisecond))
	if bob < 5 || alice < 5 {
		t.Errorf("too few reads to say: bob %d, alice %d", bob, alice)
	}
	if bobRefused != 0 {
		t.Errorf("bob had %d of %d reads refused while alice kept two going", bobRefused, bob)
	}
	// His read waits for the search running when it came, then has its own: two searches, and a margin for a
	// search that ran long under load.
	if bobWorst > 3*search+time.Second {
		t.Errorf("bob's longest read took %v, against one search of %v: he waited behind more than the running search", bobWorst, search)
	}
	if aliceRefused != 0 {
		t.Errorf("alice had %d of %d reads refused", aliceRefused, alice)
	}
	// The control: master's logd, with the turn to whoever wakes first.
	if before := os.Getenv("LOGD_BINARY_BEFORE"); before != "" {
		bw, _, s2, b2, br2, a2, ar2 := run(t, before)
		t.Logf("RESULT control, logd before the turn by asker: one search %v; bob %d reads, %d refused, the longest served %v; alice %d reads, %d refused",
			s2.Round(time.Millisecond), b2, br2, bw.Round(time.Millisecond), a2, ar2)
		if br2 == 0 && bw <= 3*s2+time.Second {
			t.Errorf("control: the logd before the change kept bob as well, so this test can't tell (bob %d refused, longest %v)", br2, bw)
		}
	} else {
		t.Log("no LOGD_BINARY_BEFORE: the control against the logd before the change was not run")
	}
}
