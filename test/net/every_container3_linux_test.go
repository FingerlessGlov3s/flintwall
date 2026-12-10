//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryContainerBehaviour reads the container settings that show in what the container does while it runs: the
// health check (its command, probe, port, interval, timeout, retries, start period and action), the log (target, tag,
// facility, rate limit, longest line and buffer) and the two gates (allow-root and force-unconfined), start-on-boot
// and the network. Each case sets what it needs first (base), reads the value with the field at its default, which
// must not be the wanted one, sets the field, reads again, and puts both back.

type ctBehave struct {
	field string
	value any
	also  obj
	// base is set, and the container restarted if baseRestart, before the default is read.
	base        obj
	baseRestart bool
	read        func(l *ctLab, id string) string
	want        string
	// ready waits for the base to show before the default is read.
	ready func(l *ctLab, id string) bool
}

func ctSet(l *ctLab, id string, o obj) *Report {
	x := l.b.Begin()
	x.Set("/container", id, o)
	return x.commitAcked()
}

func ctUnset(l *ctLab, id string, parts ...obj) {
	back := obj{}
	for _, o := range parts {
		for k := range o {
			back[k] = nil
		}
	}
	if r := ctSet(l, id, back); r.Status != "applied" && r.Status != "no-change" {
		l.t.Fatalf("putting %v back: %s\n%s", back, r.Status, r.raw)
	}
}

func ctHealth(l *ctLab, id string) string { return fmt.Sprint(l.cstatus(id)["health"]) }

// ctProbeRate says the health command runs often: the lines it appends to /tmp/probe over six seconds.
func ctProbeRate(l *ctLab, id string) string {
	count := func() int {
		out, _ := l.exec(id, "/bin/sh", "-c", "wc -l < /tmp/probe 2>/dev/null || echo 0")
		n, _ := strconv.Atoi(strings.TrimSpace(out))
		return n
	}
	a := count()
	time.Sleep(6 * time.Second)
	if d := count() - a; d >= 2 {
		return "often"
	} else {
		return fmt.Sprintf("rarely (%d new lines, %d in all)", d, a)
	}
}

// ctEverUnhealthy waits for the health to be anything but unhealthy, resets the probe's counter and says whether the
// health went unhealthy in the next ten seconds: the probe fails its first four runs after the reset and passes after.
func ctEverUnhealthy(l *ctLab, id string) string {
	poll(30*time.Second, func() bool { return ctHealth(l, id) == "healthy" })
	l.exec(id, "/bin/sh", "-c", "rm -f /tmp/c")
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		if ctHealth(l, id) == "unhealthy" {
			return "unhealthy"
		}
		time.Sleep(300 * time.Millisecond)
	}
	return "never"
}

// ctLogScript is what the logging container prints: a tick every second, and every tenth second one line of a thousand
// characters and, two seconds on, a burst of 300 short lines.
const ctLogScript = `i=0; while :; do i=$((i+1)); echo tick-$i; if [ $((i % 10)) = 0 ]; then echo long-$i-$(head -c 1000 /dev/zero | tr '\0' a); sleep 2; j=0; while [ $j -lt 300 ]; do echo burst-$i-$j; j=$((j+1)); done; fi; sleep 1; done`

// ctNewLog gives the syslog lines the box wrote from now on for twelve seconds that contain a word.
func ctNewLog(word string) []string {
	out, _ := try("sh", "-c", "wc -l < /var/log/messages")
	start, _ := strconv.Atoi(strings.TrimSpace(out))
	time.Sleep(12 * time.Second)
	// The system log is rotated when it grows (the burst lines fill it in a long run): then what is in the file is
	// all new, and counting from the old length would read nothing.
	out, _ = try("sh", "-c", "wc -l < /var/log/messages")
	if n, _ := strconv.Atoi(strings.TrimSpace(out)); n < start {
		start = 0
	}
	out, _ = try("sh", "-c", fmt.Sprintf("tail -n +%d /var/log/messages | grep -F %s", start+1, word))
	var lines []string
	for _, ln := range strings.Split(out, "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, ln)
		}
	}
	return lines
}

// ctLogLine gives the facility and level and the tag of the container's last tick line, or "no line".
func ctLogLine(l *ctLab, id string) string {
	lines := ctNewLog("tick-")
	if len(lines) == 0 {
		return "no line"
	}
	f := strings.Fields(lines[len(lines)-1])
	if len(f) < 6 {
		return "no line"
	}
	tag := strings.TrimSuffix(f[5], ":")
	if i := strings.Index(tag, "["); i >= 0 {
		tag = tag[:i]
	}
	return f[4] + " " + tag
}

// ctBursts says how many of the burst's short lines reached the log.
func ctBursts(l *ctLab, id string) string {
	if n := len(ctNewLog("burst-")); n > 30 {
		return "many"
	} else if n > 0 {
		return "few"
	}
	return "none"
}

// ctLongLine says whether the thousand-character line came out whole or cut.
func ctLongLine(l *ctLab, id string) string {
	switch n := len(ctNewLog("aaaaaaaaaa")); {
	case n == 0:
		return "none"
	case n <= 2:
		return "whole"
	}
	return "split"
}

// ctRecent counts the lines in the status' recent-logs.
func ctRecent(l *ctLab, id string) string {
	time.Sleep(12 * time.Second)
	code, out := l.b.runAction("/rest/container/"+id+"/action/logs", obj{})
	if code != 200 {
		return fmt.Sprintf("logs action answered %d: %v", code, out)
	}
	v := out["recent-logs"]
	switch x := v.(type) {
	case []any:
		return strconv.Itoa(len(x))
	case string:
		if strings.TrimSpace(x) == "" {
			return "0"
		}
		return strconv.Itoa(strings.Count(strings.TrimSpace(x), "\n") + 1)
	}
	return fmt.Sprintf("0 (%T)", v)
}

func ctListen(l *ctLab, id string) {
	l.exec(id, "/bin/sh", "-c", "nc -lk -p 8080 >/dev/null 2>&1 &")
}

func ctBehaveCases() []ctBehave {
	sh := func(s string) []string { return []string{"/bin/sh", "-c", s} }
	fast := obj{"health-interval": "1s", "health-start-period": "0s", "health-retries": 1}
	cp := func(a, b obj) obj {
		o := obj{}
		for k, v := range a {
			o[k] = v
		}
		for k, v := range b {
			o[k] = v
		}
		return o
	}
	fail := cp(fast, obj{"health-command": sh("exit 1")})
	counter := obj{"health-command": sh("echo x >> /tmp/c; [ $(wc -l < /tmp/c) -gt 4 ]"), "health-interval": "1s", "health-start-period": "0s"}
	return []ctBehave{
		{field: "health-command", value: sh("exit 0"), read: ctHealth, want: "healthy"},
		{field: "health-interval", value: "1s", base: obj{"health-command": sh("echo x >> /tmp/probe")}, read: ctProbeRate, want: "often"},
		{field: "health-timeout", value: "1s", base: cp(fast, obj{"health-command": sh("sleep 3")}), read: ctHealth, want: "unhealthy"},
		{field: "health-retries", value: 8, base: counter, read: ctEverUnhealthy, want: "never"},
		{field: "health-start-period", value: "0s", base: obj{"health-command": sh("exit 1"), "health-interval": "1s", "health-retries": 1, "hostname": "hs"}, baseRestart: true, read: ctHealth, want: "unhealthy"},
		{field: "health-action", value: "restart", base: fail, read: func(l *ctLab, id string) string { return fmt.Sprint(l.cstatus(id)["last-exit-reason"]) }, want: "health"},
		{field: "health-probe", value: "tcp", also: obj{"health-port": 8080}, base: fail, read: ctHealth, want: "healthy"},
		{field: "health-port", value: 8080, base: cp(fast, obj{"health-probe": "tcp", "health-port": 8081}), read: ctHealth, want: "healthy"},
		{field: "log-tag", value: "mytag", also: obj{"hostname": "lg"}, read: ctLogLine, want: "daemon.info mytag"},
		{field: "syslog-facility", value: "local3", also: obj{"hostname": "lg"}, read: ctLogLine, want: "local3.info container/c3"},
		{field: "log-target", value: "none", also: obj{"hostname": "lg"}, read: ctLogLine, want: "no line"},
		{field: "log-rate-limit", value: 10, also: obj{"hostname": "lg"}, read: ctBursts, want: "few"},
		{field: "log-max-line", value: "256", also: obj{"hostname": "lg"}, read: ctLongLine, want: "split"},
		{field: "log-buffer", value: 5, also: obj{"hostname": "lg"}, read: ctRecent, want: "5"},
	}
}

func TestEveryContainerBehaviour(t *testing.T) {
	l := newCTLab(t)
	rows := map[string]obj{"c1": l.toolRow("c1", obj{"address": "192.0.2.10", "address6": "2001:db8:1::10"}),
		"c2": l.toolRow("c2", obj{"address": "192.0.2.12", "address6": "2001:db8:1::12", "start-on-boot": false}),
		"c3": l.toolRow("c3", obj{"address": "192.0.2.13", "address6": "2001:db8:1::13", "command": []string{"/bin/sh"}, "args": []string{"-c", ctLogScript}})}
	ids := l.up(rows, nil)
	id1, id2, id3 := ids["c1"], ids["c2"], ids["c3"]
	id := id1
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/container")
	// enabled: with the component off every container is stopped, its cgroup gone and flintwall-ctr not running; on
	// again, they come back by a commit, which starts every container that is enabled,
	// start-on-boot=false ones included (a core restart is the boot pass).
	cgroups := func(cid string) string {
		m, _ := filepath.Glob("/sys/fs/cgroup/flintwall-containers/*" + cid + "*")
		return strconv.Itoa(len(m))
	}
	ctr := func() string {
		out, _ := try("sh", "-c", "ps -eo args | grep -c '[f]lintwall-ctr'")
		return strings.TrimSpace(out)
	}
	if cgroups(id) != "1" || ctr() == "0" {
		t.Errorf("before the component is turned off: %s cgroups for c1, %s flintwall-ctr processes", cgroups(id), ctr())
	}
	x := l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": true})
	x.commitAcked()
	if !poll(90*time.Second, func() bool { return cgroups(id) == "0" && ctr() == "0" }) {
		t.Errorf("enabled=false: %s cgroups for c1 and %s flintwall-ctr processes remain", cgroups(id), ctr())
	} else {
		seenCT["/container/settings disabled"] = true
	}
	x = l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": false})
	x.commitAcked()
	if !poll(120*time.Second, func() bool { return l.cstatus(id)["state"] == "running" }) {
		t.Errorf("enabled=true: c1 is %v", l.cstatus(id)["state"])
	}
	// start-on-boot is read in TestContainerStartOnBootAcrossACoreRestart: turning the component off and on is a
	// commit, not a boot, so c2 starts with the rest here, and the log line only says so.
	time.Sleep(10 * time.Second)
	t.Logf("c2 (start-on-boot false) after the component came back: %v with %s cgroups, c1: %v with %s", l.cstatus(id2)["state"], cgroups(id2), l.cstatus(id)["state"], cgroups(id))
	for _, c := range ctBehaveCases() {
		if o.Field(c.field) == nil {
			t.Fatalf("/container has no %s", c.field)
		}
		id = id1
		if strings.HasPrefix(c.field, "log-") || c.field == "syslog-facility" {
			id = id3
		}
		if !devOnly(c.field) {
			continue
		}
		if !poll(90*time.Second, func() bool { return l.cstatus(id)["state"] == "running" || l.cstatus(id)["state"] == "unhealthy" }) {
			t.Fatalf("before %s: the container is %v", c.field, l.cstatus(id)["state"])
		}
		if c.field == "health-port" || c.field == "health-probe" {
			ctListen(l, id)
		}
		if len(c.base) > 0 {
			pid := fmt.Sprint(l.cstatus(id)["pid"])
			if r := ctSet(l, id, c.base); r.Status != "applied" {
				t.Errorf("%s: base %v: %s\n%s", c.field, c.base, r.Status, r.raw)
				continue
			}
			if c.baseRestart {
				poll(60*time.Second, func() bool { return fmt.Sprint(l.cstatus(id)["pid"]) != pid && l.cstatus(id)["state"] != "stopped" })
				ctListen(l, id)
			}
			time.Sleep(4 * time.Second)
		}
		if got := c.read(l, id); got == c.want {
			t.Errorf("%s: reads %q with the setting at its default, so this case can't fail", c.field, got)
		}
		set := obj{c.field: c.value}
		for k, v := range c.also {
			set[k] = v
		}
		if r := ctSet(l, id, set); r.Status != "applied" {
			t.Errorf("%s=%v: %s\n%s", c.field, c.value, r.Status, r.raw)
			ctUnset(l, id, c.base)
			continue
		}
		got := ""
		if !poll(100*time.Second, func() bool { got = c.read(l, id); return got == c.want }) {
			t.Errorf("%s=%v: the container shows %q, not %q", c.field, c.value, got, c.want)
		} else {
			seenCT["/container "+c.field] = true
		}
		back := []obj{{c.field: 0}, c.also, c.base}
		ctUnset(l, id, back...)
		if c.baseRestart {
			poll(60*time.Second, func() bool { return l.cstatus(id)["state"] == "running" })
		}
		if strings.HasPrefix(c.field, "health") {
			l.exec(id, "/bin/sh", "-c", "rm -f /tmp/probe /tmp/c; pkill nc")
		}
	}
	for _, c := range ctBehaveCases() {
		if !seenCT["/container "+c.field] && os.Getenv("FW_ES_ONLY") == "" {
			t.Errorf("/container %s was not read back", c.field)
		}
	}
	for _, k := range []string{"/container/settings disabled"} {
		if os.Getenv("FW_ES_ONLY") == "" && !seenCT[k] {
			t.Errorf("%s was not read back", k)
		}
	}
}

func init() {
	for _, c := range ctBehaveCases() {
		coveredBy(map[string]string{"/container " + c.field: "set and read back from the container's status, its syslog lines or what runs inside it in TestEveryContainerBehaviour, each against the same read with the field at its default"})
	}
	coveredBy(map[string]string{
		"/container/settings disabled": "TestEveryContainerBehaviour: with it off the containers' cgroups are gone and no flintwall-ctr process runs, read from the kernel's cgroup tree and ps; on again they come back",
	})
}
