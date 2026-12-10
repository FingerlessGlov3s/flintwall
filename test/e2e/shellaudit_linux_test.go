//go:build linux

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/store"
)

// T-SHELL-2, the audit path of /system/shell command= on a running core: the real flintwalld and sshd, the command run over SSH on IPv4 and on IPv6 (the
// command runs on the core either way; the family is only the way in), and the audit log read from
// disk, not through the product.
//
//   - the start of a command is on disk before the command runs (the command greps the log for its
//     own text from inside), and shell.command-end follows it with the same run id;
//   - the 4 MiB cap: a command that prints 5 MiB gets the first 4 MiB, the CLI says what was cut,
//     and the end entry counts the dropped bytes; control, a 1 MiB output arrives whole;
//   - a backgrounded child that holds the output: the call returns once the shell has ended and the
//     wait for the pipe has run out, not when the child does; control, a child with its output
//     redirected returns at once. The child is killed by pid at the end;
//   - the audit log unwritable (the state dataset full): the command runs, because the owner chose
//     that the box can always be got into to free a full disk, and it is loud: the shell-unaudited
//     alarm names who, the command is on no record, and when space is back the held record reaches
//     the audit log and the alarm clears. Control: the same command with space is on record, no
//     alarm. A refusal needs an audit error that is not about writing, which a full disk is not;
//     that case is TestShellRefusedWhenTheAuditFailureIsNotAboutWriting in internal/commit.
//
// Runs where TestM6 does: root, FLINTWALL_BIN, and openssh-server-pam.
func TestM6ShellAudit(t *testing.T) {
	l := newLab(t)
	l.setup()
	c := &checker{t: t}
	t.Cleanup(func() {
		t.Logf("shell audit: %d passed, %d failed", c.ok, c.bad)
		if c.bad > 0 {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 40))
		}
	})
	alice := func(from, command string) sshResult {
		return l.ssh("alice", from, l.pw["alice"], `/system/shell command="`+command+`"`, "")
	}

	// One-shot commands, each family: root's id, the marker, and exit status 0.
	for _, from := range []string{cli4, cli6} {
		r := alice(from, "echo oneshot-"+strconv.Itoa(len(from))+"; id -u")
		c.check("one-shot command from "+from+" runs as root", r.code == 0 && strings.HasSuffix(strings.TrimSpace(r.out), "\n0") && strings.Contains(r.out, "oneshot-"), r)
	}
	// Control for the exit status: a failing command's status is the CLI's.
	r := alice(cli4, "exit 3")
	c.check("a failing command's exit status is reported", r.code != 0 && strings.Contains(r.stderr, "exited 3"), r)

	// Started before it runs, ended after, the same run id.
	endsBefore := len(auditOf("shell.command-end"))
	r = alice(cli4, "grep -c ORDERMARK-1 /var/lib/flintwall/audit/audit.log; grep -c shell.command-en[d] /var/lib/flintwall/audit/audit.log")
	f := strings.Fields(r.out)
	c.check("the command's start is on disk before it runs, and no end is yet", r.code == 0 && len(f) == 2 && f[0] == "1" && f[1] == strconv.Itoa(endsBefore), r, endsBefore)
	all := readAudit(t)
	var start, end *store.AuditEntry
	for i := range all {
		if all[i].Event == "shell.command" && strings.Contains(all[i].Detail, "ORDERMARK-1") {
			start = &all[i]
		}
	}
	if start != nil {
		runID := strings.Fields(strings.TrimPrefix(start.Detail, "run "))[0]
		runID = strings.TrimSuffix(runID, ":")
		for i := range all {
			if all[i].Event == "shell.command-end" && strings.HasPrefix(all[i].Detail, "run "+runID+" ") {
				end = &all[i]
			}
		}
		c.check("shell.command is `started`, by alice, with the text", start.Result == "started" && start.User == "alice" && strings.Contains(start.Detail, "grep -c ORDERMARK-1"), *start)
	}
	c.check("shell.command-end has the run id of the start, a later seq, and success", start != nil && end != nil && end.Seq > start.Seq && end.Result == "success" && strings.Contains(end.Detail, "exited 0"), start, end)

	// The 4 MiB cap.
	big := alice(cli4, "yes xxxxxxxxxxxxxxx | head -c 5242880")
	c.check("5 MiB of output arrives as the first 4 MiB", big.code == 0 && len(big.out) == 4<<20, big.code, len(big.out))
	c.check("the CLI says what was cut", strings.Contains(big.stderr, "cut at 4194304 bytes") && strings.Contains(big.stderr, "1048576 more"), big.stderr)
	var capEnd string
	for _, e := range auditOf("shell.command-end") {
		if strings.Contains(e.Detail, "output truncated") {
			capEnd = e.Detail
		}
	}
	c.check("the end entry says 1048576 bytes were dropped", strings.Contains(capEnd, "output truncated: 1048576 bytes dropped"), capEnd)
	one := alice(cli6, "yes xxxxxxxxxxxxxxx | head -c 1048576")
	c.check("control: 1 MiB arrives whole, nothing cut", one.code == 0 && len(one.out) == 1<<20 && !strings.Contains(one.stderr, "cut at"), one.code, len(one.out), one.stderr)

	// A backgrounded child holding the output.
	t0 := time.Now()
	held := alice(cli4, "sleep 311 & echo child=$!; echo parent-done")
	took := time.Since(t0)
	child := ""
	for _, ln := range strings.Split(held.out, "\n") {
		if v, ok := strings.CutPrefix(ln, "child="); ok {
			child = strings.TrimSpace(v)
		}
	}
	c.check("a backgrounded child holding the output: the call returns with the shell's output", held.code == 0 && strings.Contains(held.out, "parent-done") && child != "", held)
	c.check("it returns after the pipe wait, long before the child ends", took > 4*time.Second && took < 30*time.Second, took)
	if child != "" {
		killIfSleep(t, child)
	}
	t0 = time.Now()
	free := alice(cli4, "sleep 312 >/dev/null 2>&1 & echo child=$!; echo parent-done")
	tookFree := time.Since(t0)
	for _, ln := range strings.Split(free.out, "\n") {
		if v, ok := strings.CutPrefix(ln, "child="); ok {
			killIfSleep(t, strings.TrimSpace(v))
		}
	}
	c.check("control: a child with its output redirected doesn't hold the call", free.code == 0 && strings.Contains(free.out, "parent-done") && tookFree < 3*time.Second, tookFree, free)

	// The audit log unwritable: the state dataset full.
	// Straight to the API on the local socket: the CLI makes a session first, and a session is on the
	// audit record too, so with the log unwritable the CLI is refused before the command is sent.
	rootCmd := func(command string) (string, error) { return l.rootShell(command) }
	ctlOut, err := rootCmd("echo with-space-1")
	c.check("control: with space the command runs, is on record, and there is no alarm", err == nil && strings.Contains(ctlOut, "with-space-1") &&
		len(auditContaining("shell.command", "with-space-1")) == 1 && !strings.Contains(l.alarmKinds(), "shell-unaudited"), ctlOut, err, l.alarmKinds())

	filler := fillStateDataset(t)
	var out string
	last := -1
	for i := 0; i < 40 && !strings.Contains(l.alarmKinds(), "shell-unaudited"); i++ {
		last = i
		out, err = rootCmd(fmt.Sprintf("echo no-space-%d > /run/flintwall/unaudited-proof; cat /run/flintwall/unaudited-proof", i))
		if err != nil {
			t.Logf("command %d with the dataset full: %v", i, err)
		}
	}
	c.check("with the audit log unwritable the command still runs", err == nil && strings.Contains(out, "no-space-"), out, err)
	c.check("and the shell-unaudited alarm is raised", strings.Contains(l.alarmKinds(), "shell-unaudited"), l.alarmKinds())
	detail := l.alarmDetail("shell-unaudited")
	c.check("the alarm names who ran it, from where, and the command", strings.Contains(detail, "root") && strings.Contains(detail, "no-space-") && strings.Contains(detail, "can't be written"), detail)
	// The commands before the one that found the page full were recorded; the last was not, and
	// is the one the alarm is about.
	lastText := fmt.Sprintf("echo no-space-%d ", last)
	c.check("the command that ran unaudited is on no record on disk", last >= 0 && len(auditContaining("shell.command", lastText)) == 0 && strings.Contains(detail, lastText), lastText, detail)
	c.check("the daemon logged it at error level", strings.Contains(l.dlog.String(), "shell-unaudited"), tail(l.dlog.String(), 5))

	// Space back: the next audited write flushes the held record and clears the alarm.
	os.Remove(filler)
	out, err = rootCmd("echo with-space-2")
	c.check("space back: the next command runs and is on record", err == nil && strings.Contains(out, "with-space-2") && len(auditContaining("shell.command", "with-space-2")) == 1, out, err)
	held2 := auditOf("shell.unaudited")
	c.check("the held record reached the audit log, naming the command", len(held2) >= 1 && strings.Contains(held2[len(held2)-1].Detail, lastText) && held2[len(held2)-1].User == "root", held2)
	c.check("the alarm is cleared once the record is in", !strings.Contains(l.alarmKinds(), "shell-unaudited"), l.alarmKinds())
	// The chain over the whole file still holds after all of it.
	vout, verr := l.root("verify")
	c.check("the audit chain verifies after the full-disk episode", verr == nil && !strings.Contains(vout, `"reason"`), vout, verr)
}

// auditPath is the audit log on the box, as the lab lays it out.
const auditPath = "/var/lib/flintwall/audit/audit.log"

func readAudit(t *testing.T) []store.AuditEntry {
	t.Helper()
	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []store.AuditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<22)
	for sc.Scan() {
		var e store.AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("an audit line doesn't parse: %v", err)
		}
		out = append(out, e)
	}
	return out
}

// auditOf and auditContaining read the log fresh each time. They are closures over nothing but the
// file, so a failed read is an empty answer and the check that uses it fails.
func auditOf(event string) []store.AuditEntry {
	var out []store.AuditEntry
	f, err := os.Open(auditPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<22)
	for sc.Scan() {
		var e store.AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

func auditContaining(event, text string) []store.AuditEntry {
	var out []store.AuditEntry
	for _, e := range auditOf(event) {
		if strings.Contains(e.Detail, text) {
			out = append(out, e)
		}
	}
	return out
}

// fillStateDataset caps /var/lib/flintwall (a tmpfs in this lab) at what it holds plus a little,
// and fills the rest with a file, so writes there fail with ENOSPC as on a full state dataset. It
// returns the file to remove to give the space back.
func fillStateDataset(t *testing.T) string {
	t.Helper()
	const dir = "/var/lib/flintwall"
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	used := (st.Blocks - st.Bfree) * uint64(st.Bsize)
	size := used + 64<<10
	if err := unix.Mount("", dir, "", unix.MS_REMOUNT, fmt.Sprintf("size=%d", size)); err != nil {
		t.Fatalf("capping %s at %d bytes: %v", dir, size, err)
	}
	filler := filepath.Join(dir, "filler")
	f, err := os.OpenFile(filler, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, 4096)
	for {
		if _, err := f.Write(buf); err != nil {
			if !errorIsNoSpace(err) {
				t.Fatalf("filling: %v", err)
			}
			break
		}
	}
	t.Cleanup(func() {
		os.Remove(filler)
		unix.Mount("", dir, "", unix.MS_REMOUNT, "size=50%")
	})
	if err := unix.Statfs(dir, &st); err != nil || st.Bavail != 0 {
		t.Fatalf("the dataset isn't full: %v %d free blocks", err, st.Bavail)
	}
	return filler
}

func errorIsNoSpace(err error) bool { return strings.Contains(err.Error(), syscall.ENOSPC.Error()) }

// killIfSleep kills a pid the test started, after reading that it is a sleep.
func killIfSleep(t *testing.T, pid string) {
	t.Helper()
	data, err := os.ReadFile("/proc/" + pid + "/cmdline")
	if err != nil {
		return
	}
	if !strings.HasPrefix(string(data), "sleep\x00") {
		t.Errorf("pid %s is not the sleep: %q", pid, data)
		return
	}
	n, _ := strconv.Atoi(pid)
	syscall.Kill(n, syscall.SIGKILL)
}

// alarmDetail is the detail of the alarm of a kind, from the API on the box's own socket.
func (l *lab) alarmDetail(kind string) string {
	cl := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/run/flintwall/api.sock")
	}}}
	resp, err := cl.Get("http://flintwall/rest/alarm")
	if err != nil {
		return "error: " + err.Error()
	}
	defer resp.Body.Close()
	var doc struct {
		Alarms []struct {
			Kind   string `json:"kind"`
			Detail string `json:"detail"`
		} `json:"alarms"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "error: " + err.Error()
	}
	for _, a := range doc.Alarms {
		if a.Kind == kind {
			return a.Detail
		}
	}
	return ""
}

// rootShell is /system/shell command= sent as root on the box's own socket, with no CLI session.
func (l *lab) rootShell(command string) (string, error) {
	cl := http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/run/flintwall/api.sock")
	}}}
	body, _ := json.Marshal(map[string]any{"command": command})
	resp, err := cl.Post("http://flintwall/rest/system/shell/action/command", "application/json", strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var doc struct {
		Output string `json:"output"`
	}
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %d: %s", resp.StatusCode, data)
	}
	json.Unmarshal(data, &doc)
	return doc.Output, nil
}
