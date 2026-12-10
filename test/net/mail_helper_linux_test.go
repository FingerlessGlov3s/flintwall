//go:build linux

package nettest

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-NOTIFY-HELPER. Alarm mail leaves the box as the notify user, through fw-notify, and not as the
// core's root: a mail server in the far namespace holds the connection after DATA, and the box's own
// socket table (ss -p, a different reader from the product's) names the process that holds the connection
// to it, and /proc says which user that process is. On both families. The positive control is the same read finding the connection at all, and the
// notify user's id from the system, so a socket owned by root would read differently; the test
// action's answer says the message was taken.
func TestAlarmMailLeavesAsTheNotifyUser(t *testing.T) {
	requireLab(t)
	uidOut, err := try("id", "-u", "flintwall-notify")
	if err != nil {
		prereq(t, "no flintwall-notify user on this VM")
	}
	notifyUID := strings.TrimSpace(uidOut)
	// The helper where the notify user can run it: the suite's directory is root's.
	dir, err := os.MkdirTemp("", "fwnotify")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	data, err := os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "fw-notify"))
	if err != nil {
		t.Fatalf("this needs fw-notify in FLINTWALL_BIN, as test/lab/run-net-tests.sh builds it: %v", err)
	}
	helper := filepath.Join(dir, "fw-notify")
	if err := os.WriteFile(helper, data, 0o755); err != nil {
		t.Fatal(err)
	}
	b := newBox(t, "fw")
	b.Args = append(b.Args, "--notify-helper", helper)
	w := wan(t, b, 1, "isp1")
	b.Start()
	x := b.Begin()
	addWAN(x, w)
	ids := map[string]string{}
	for _, f := range both {
		ids[f.name] = x.Add("/system/notification", obj{"name": "mail-" + f.name, "server": w.gw(f), "port": 25, "security": "none",
			"from": "fw@example.net", "to": []string{"ops@example.net"}})
		serve(t, w.NS, "smtp", joinPort(w.gw(f), 25), "")
	}
	x.Commit()
	procRe := regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
	for _, f := range both {
		f := f
		done := make(chan obj, 1)
		go func() { done <- b.Action("/rest/system/notification/"+ids[f.name]+"/action/test", obj{}) }()
		var owner, proc string
		var answered obj
		eventually(t, 10*time.Second, f.name+": the connection to the mail server", func() bool {
			if answered == nil {
				select {
				case answered = <-done:
					t.Logf("%s: the test action answered before a connection was seen: %v\nlog: %s", f.name, answered, b.Log())
				default:
				}
			}
			out, _ := b.NS.Try("ss", f.flag, "-tnpH", "state", "established", "dport", "=", ":25")
			if m := procRe.FindStringSubmatch(out); m != nil {
				if st, err := os.ReadFile("/proc/" + m[2] + "/status"); err == nil {
					for _, l := range strings.Split(string(st), "\n") {
						if f := strings.Fields(l); len(f) >= 2 && f[0] == "Uid:" {
							owner, proc = f[1], m[1]
						}
					}
				}
			}
			return owner != ""
		})
		if proc != "fw-notify" {
			t.Errorf("%s: the connection is held by %q, want fw-notify", f.name, proc)
		}
		if owner != notifyUID {
			t.Errorf("%s: the connection to the mail server belongs to uid %s, want the notify user's %s", f.name, owner, notifyUID)
		}
		if owner == strconv.Itoa(os.Getuid()) {
			t.Errorf("%s: the connection is the core's own (uid %s)", f.name, owner)
		}
		res := answered
		if res == nil {
			select {
			case res = <-done:
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: the test action never answered", f.name)
			}
		}
		if got := res["mail-"+f.name]; got != "sent" {
			t.Errorf("%s: the test action says %v\nlog: %s", f.name, res, b.Log())
		}
	}
}
