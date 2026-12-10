//go:build linux

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// T-BACKUP-1 (restore-personal once never restored a preference): on the
// real flintwalld and sshd, users set their own preferences over SSH (alice on IPv4, carol on IPv6), a
// backup is made, the preferences are changed and a user is removed, and `restore-personal` puts back
// the ones for users the box still has and names the one it hasn't.
//   - the control for every "restored" is the value read before the restore, which is different;
//   - a read-only user (bob) is refused and a full user (alice) is not, which is the control; a wrong
//     passphrase is refused and changes nothing;
//   - bob never set a preference and has none afterwards: it gives nothing to a user who had nothing;
//   - the restore is in the audit log.
//
// The enrolments of the TOTP half are covered by the unit tests and the TOTP lab test, not here.
// Preferences are the user's own and outside the commit model, and no address is involved in the
// restore: the SSH logins on IPv4 and IPv6 only set and read the values.
func TestM6RestorePersonal(t *testing.T) {
	l := newLab(t)
	l.setup()
	c := &checker{t: t}
	t.Cleanup(func() {
		t.Logf("restore-personal: %d passed, %d failed", c.ok, c.bad)
		if c.bad > 0 {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 40))
		}
	})
	const pass = "a long passphrase for the backup"
	// What the box holds for a user, read from its state file rather than through the CLI that wrote
	// it (the CLI's own read is not the check). The `from` of a call is where the CLI session that
	// follows it runs from; the file does not depend on it.
	hist := func(user, _ string) string {
		data, err := os.ReadFile("/var/lib/flintwall/config/state/preferences.json")
		if err != nil {
			return "no file: " + err.Error()
		}
		var all map[string]map[string]map[string]any
		if err := json.Unmarshal(data, &all); err != nil {
			return "unreadable: " + err.Error()
		}
		v, ok := all["/system/user/preferences"][user]["history-size"]
		if !ok {
			return ""
		}
		return fmt.Sprint(v)
	}
	set := func(user, from, v string) {
		t.Helper()
		if r := l.ssh(user, from, l.pw[user], "/system/user/preferences set history-size="+v, ""); r.code != 0 {
			t.Fatalf("%s sets history-size=%s: %v", user, v, r)
		}
	}
	set("alice", cli4, "7")
	set("carol", cli6, "9")
	c.check("before the backup alice has 7 and carol 9", hist("alice", cli4) == "7" && hist("carol", cli6) == "9", hist("alice", cli4), hist("carol", cli6))
	bobBefore := hist("bob", cli4)

	code, body := l.rootAction("/rest/system/backup/action/create", map[string]any{"passphrase": pass, "include-secrets": true})
	var made struct {
		File string `json:"file"`
	}
	json.Unmarshal(body, &made)
	if code != 200 || made.File == "" {
		t.Fatalf("making the backup: %d %s", code, body)
	}

	// Different values and one user fewer.
	set("alice", cli4, "3")
	l.rootOK("/system/user remove where name=carol", "/commit")
	c.check("control: alice's value is 3 now", hist("alice", cli4) == "3", hist("alice", cli4))

	// A wrong passphrase is refused and changes nothing.
	code, body = l.rootAction("/rest/system/backup/action/restore-personal", map[string]any{"file": made.File, "passphrase": "not the passphrase at all"})
	c.check("a wrong passphrase is refused", code != 200, code, string(body))
	c.check("and changes nothing", hist("alice", cli4) == "3", hist("alice", cli4))

	// A read-only user can't write anything, preferences included: refused, and nothing changes.
	r := l.ssh("bob", cli4, l.pw["bob"], fmt.Sprintf(`/system/backup restore-personal file=%s passphrase="%s"`, made.File, pass), "")
	c.check("a read-only user is refused", r.code != 0 && hist("alice", cli4) == "3", r, hist("alice", cli4))

	// A user with write permission may put back a file with preferences only: backup-secrets is for
	// the TOTP enrolments in a file (the control for the refusal above is that this one works).
	r = l.ssh("alice", cli6, l.pw["alice"], fmt.Sprintf(`/system/backup restore-personal file=%s passphrase="%s"`, made.File, pass), "")
	c.check("a full user's restore-personal succeeds, for one user, and names carol as skipped", r.code == 0 && strings.Contains(r.out, "preferences: 1") && strings.Contains(r.out, "skipped-users: carol"), r)
	c.check("alice has her 7 back (read over IPv4)", hist("alice", cli4) == "7", hist("alice", cli4))
	c.check("and over IPv6", hist("alice", cli6) == "7", hist("alice", cli6))
	c.check("bob, who set nothing, still has nothing", hist("bob", cli4) == bobBefore, bobBefore, hist("bob", cli4))
	audit := l.rootOK("audit")
	c.check("the restore is in the audit log, by alice", strings.Contains(audit, `"backup.restore-personal"`) && strings.Contains(audit, "preferences of 1 users"), tail(audit, 3))

	// A new carol does not inherit the old carol's preference.
	l.rootOK("/system/user add name=carol group=full allowed-address=192.0.2.0/24,2001:db8:1::/48 password="+l.pw["carol"], "/commit message=carol-again")
	c.check("a user added later has none of the old user's preferences", hist("carol", cli6) == "", hist("carol", cli6))
}

// rootAPI sends a request as root on the box's own socket, with a JSON body.
func (l *lab) rootAPI(method, path string, body any) (int, []byte) {
	cl := http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/run/flintwall/api.sock")
	}}}
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, "http://flintwall"+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

// rootAction runs an action as root and follows it to its end when it ran as a job (202 and the job): 200
// and its result, or 500 and the problems, as the action answered before it became a job (A-3475).
func (l *lab) rootAction(path string, body any) (int, []byte) {
	code, out := l.rootAPI("POST", path, body)
	var s struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	if code != http.StatusAccepted || json.Unmarshal(out, &s) != nil || s.Job.ID == "" {
		return code, out
	}
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		_, data := l.rootAPI("GET", "/rest/job/"+s.Job.ID, nil)
		var j struct {
			Job struct {
				State    string          `json:"state"`
				Result   json.RawMessage `json:"result"`
				Problems json.RawMessage `json:"problems"`
			} `json:"job"`
		}
		if json.Unmarshal(data, &j) == nil && j.Job.State != "" && j.Job.State != "running" {
			if j.Job.State == "done" {
				return 200, j.Job.Result
			}
			return 500, append([]byte(j.Job.State+" "), j.Job.Problems...)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0, []byte("the job " + s.Job.ID + " did not end")
}
