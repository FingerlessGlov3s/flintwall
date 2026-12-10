//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// cpuSeconds is a process's user and system CPU time so far, in seconds, from /proc/<pid>/stat.
func cpuSeconds(t *testing.T, pid int) float64 {
	t.Helper()
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	f := strings.Fields(s[strings.LastIndex(s, ")")+2:]) // after the command, which may hold spaces
	ut, _ := strconv.ParseFloat(f[11], 64)               // utime is field 14 overall, 12th after the state
	st, _ := strconv.ParseFloat(f[12], 64)
	return (ut + st) / 100 // USER_HZ
}

// T-WEB-POLL (A-3978): the status poll measured against the budget before the first UI window is built.
// Five windows, each a different object, are polled once a second through the web port with a session cookie and
// the background mark, for FW_POLL_SECONDS (600 in the lab run), over IPv4 and then IPv6; the core's CPU is read
// from /proc before and after, and an idle stretch of the same box is read as the control, so the cost is the
// polling's and not the box's own. The budget is under 1% of one core for the five (spec 06). Not set, it skips:
// test/lab/measure-status-poll.sh sets it.
func TestStatusPollBudget(t *testing.T) {
	secs, _ := strconv.Atoi(os.Getenv("FW_POLL_SECONDS"))
	if secs <= 0 {
		t.Skip("FW_POLL_SECONDS is not set: test/lab/measure-status-poll.sh runs this")
	}
	r := newWebRig(t, nil)
	corePID := r.b.cmd.Process.Pid
	webPIDn := webPIDNumber(t, r.b)
	windows := []string{"/rest/interface", "/rest/firewall/connection?limit=200", "/rest/routing/bgp/session", "/rest/ip/dhcp-server/active", "/rest/system/cpu/status"}
	idle := min(secs, 60)
	i0, c0 := cpuSeconds(t, corePID), time.Now()
	time.Sleep(time.Duration(idle) * time.Second)
	idleCPU := (cpuSeconds(t, corePID) - i0) / time.Since(c0).Seconds() * 100
	t.Logf("poll-budget: idle control: core %.3f%% of a core over %ds", idleCPU, idle)
	each := os.Getenv("FW_POLL_EACH") == "1"
	for _, f := range fams {
		base := webURL(r.mgmt.gw(f), 443, "")
		code, cookie := formLogin(r.mgmt, base, "alice", webPW)
		if code != "303" || cookie == "" {
			t.Fatalf("%v: login: %s %q", f, code, cookie)
		}
		// The control that the poll is a poll: a window answers 200 with the cookie, and not without it.
		for _, w := range windows {
			if code, _ := get(r.mgmt, base+w, "-H", "Cookie: "+cookie, "-H", "X-Flintwall-Background: 1"); code != "200" {
				t.Fatalf("%v %s with the cookie: %s", f, w, code)
			}
			if code, _ := get(r.mgmt, base+w); code == "200" {
				t.Fatalf("%v %s answered with no cookie", f, w)
			}
		}
		// poll runs the given windows for secs seconds and says what the polling cost the core and the web process.
		nrun := 0
		poll := func(tag string, ws []string) (costCore float64) {
			nrun++
			core0, web0, start := cpuSeconds(t, corePID), cpuSeconds(t, webPIDn), time.Now()
			var wg sync.WaitGroup
			logs := make([]string, len(ws))
			for i, w := range ws {
				logs[i] = filepath.Join(r.dir, fmt.Sprintf("poll-%v-%d-%d.log", f, nrun, i)) // the label may hold a path
				wg.Add(1)
				go func() {
					defer wg.Done()
					script := fmt.Sprintf(`end=$(( $(date +%%s) + %d )); while [ $(date +%%s) -lt $end ]; do curl -sk --max-time 4 -o /dev/null -w '%%{http_code}\n' -H %q -H 'X-Flintwall-Background: 1' %q >> %q; sleep 1; done`,
						secs, "Cookie: "+cookie, base+w, logs[i])
					r.mgmt.ns.Try("sh", "-c", script)
				}()
			}
			wg.Wait()
			el := time.Since(start).Seconds()
			core := (cpuSeconds(t, corePID) - core0) / el * 100
			web := (cpuSeconds(t, webPIDn) - web0) / el * 100
			total, ok := 0, 0
			for _, l := range logs {
				data, _ := os.ReadFile(l)
				for _, line := range strings.Fields(string(data)) {
					total++
					if line == "200" {
						ok++
					}
				}
			}
			t.Logf("poll-budget: %v %s: %d s, %d windows, %d requests, %d answered 200, core %.3f%% (idle %.3f%%, polling costs %.3f%%), web process %.3f%% of a core", f, tag, secs, len(ws), total, ok, core, idleCPU, core-idleCPU, web)
			if total < len(ws)*secs/2 || ok != total {
				t.Errorf("%v %s: %d of %d requests answered 200", f, tag, ok, total)
			}
			return core - idleCPU
		}
		if each {
			// Which window costs the most: each one alone.
			for i, w := range windows {
				if only := os.Getenv("FW_POLL_ONLY"); only != "" && !strings.Contains(","+only+",", ","+strconv.Itoa(i)+",") {
					continue
				}
				// A session of requests all marked as background is not active, so it ends at the user's idle
				// limit (A-3977): each window logs in for itself.
				if code, ck := formLogin(r.mgmt, base, "alice", webPW); code == "303" && ck != "" {
					cookie = ck
				}
				poll(w, []string{w})
			}
			continue
		}
		if cost := poll("all five", windows); cost > 1.0 {
			t.Errorf("%v: the polling costs the core %.3f%% of a core, over the 1%% budget", f, cost)
		}
	}
}
