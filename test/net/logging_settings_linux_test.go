package nettest

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
)

// startLogd runs flintwall-logd from FLINTWALL_BIN in one process, as the privilege split is
// internal/logd's TestPrivilegeSplit, with its files in the box's directory, and gives the box the
// flags to use it. It returns the control socket and the syslog socket.
func startLogd(t *testing.T, b *Box) (sock, devlog string) {
	t.Helper()
	logdBin := filepath.Join(b.bin, "flintwall-logd")
	if _, err := os.Stat(logdBin); err != nil {
		t.Fatal("this needs flintwall-logd in FLINTWALL_BIN")
	}
	sock, devlog = filepath.Join(b.dir, "logd.sock"), filepath.Join(b.dir, "devlog")
	state := filepath.Join(b.dir, "logd-state")
	out := &strings.Builder{}
	ld := exec.Command(logdBin, "-user", "", "-socket", sock, "-dev-log", devlog, "-kmsg", "", "-state-dir", state, "-log-dir", filepath.Join(b.dir, "logd-log"))
	ld.Stdout, ld.Stderr = out, out
	if err := ld.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ld.Process.Kill()
		ld.Wait()
		if t.Failed() {
			t.Logf("logd said:\n%s", out)
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("logd didn't come up: %s", out)
		}
		time.Sleep(20 * time.Millisecond)
	}
	b.Args = append(b.Args, "--logd-socket", sock, "--logd-kept", filepath.Join(state, "config.json"))
	return sock, devlog
}

// T-LOGD-1 through the real core: logging configured by a commit keeps reaching disk and a
// collector, on IPv4 and IPv6, after the core is killed. The control is the collector before the
// commit, which hears nothing from logd's defaults.
func TestLogsFlowWithTheCoreStopped(t *testing.T) {
	requireLab(t)
	b := newBox(t, "logdcore")
	sock, devlog := startLogd(t, b)
	b.Start()
	type heard struct {
		mu    sync.Mutex
		lines []string
	}
	listen := func(network, addr string) (*heard, string) {
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		h := &heard{}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					r := bufio.NewReader(c)
					for {
						n, err := r.ReadString(' ')
						if err != nil {
							return
						}
						size, _ := strconv.Atoi(strings.TrimSpace(n))
						buf := make([]byte, size)
						if _, err := io.ReadFull(r, buf); err != nil {
							return
						}
						h.mu.Lock()
						h.lines = append(h.lines, string(buf))
						h.mu.Unlock()
					}
				}()
			}
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		return h, port
	}
	v4, p4 := listen("tcp4", "127.0.0.1:0")
	v6, p6 := listen("tcp6", "[::1]:0")
	send := func(m string) {
		c, err := net.Dial("unixgram", devlog)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "<38>Nov  6 12:00:00 sshd[42]: %s", m)
		c.Close()
	}
	count := func(h *heard, m string) int {
		h.mu.Lock()
		defer h.mu.Unlock()
		n := 0
		for _, l := range h.lines {
			if strings.Contains(l, m) {
				n++
			}
		}
		return n
	}
	send("before-the-commit")
	time.Sleep(500 * time.Millisecond)
	if count(v4, "before-the-commit")+count(v6, "before-the-commit") != 0 {
		t.Fatal("the control: logd's defaults sent to a collector nobody configured")
	}
	x := b.Begin()
	x.Add(logAction, obj{"name": "v4", "target": "remote", "remote": "127.0.0.1", "remote-port": atoi(p4), "remote-protocol": "tcp", "queue-to-disk": true})
	x.Add(logAction, obj{"name": "v6", "target": "remote", "remote": "::1", "remote-port": atoi(p6), "remote-protocol": "tcp"})
	x.Add(logRule, obj{"topics": []string{"auth"}, "action": "v4"})
	x.Add(logRule, obj{"topics": []string{"auth"}, "action": "v6"})
	x.Commit()
	send("with-the-core")
	eventually(t, 10*time.Second, "the line with the core up", func() bool { return count(v4, "with-the-core") == 1 && count(v6, "with-the-core") == 1 })
	// /log through the core: the line, and the core's own lines, which it ships to logd.
	if rows := b.Rows("/rest/log?topic=auth&text=with-the-core"); len(rows) != 1 || rows[0]["program"] != "sshd" || rows[0]["source"] != "syslog" {
		t.Fatalf("/log: %v", rows)
	}
	eventually(t, 5*time.Second, "the core's own lines in /log", func() bool { return len(b.Rows("/rest/log?program=flintwalld")) > 0 })
	if st := b.Status(logAction, "v4"); fmt.Sprint(st["messages-sent"]) == "0" || st["connected"] != true {
		t.Fatalf("v4's status: %v", st)
	}

	b.Kill()
	for i := 0; i < 20; i++ {
		send(fmt.Sprintf("core-down-%02d", i))
	}
	eventually(t, 10*time.Second, "20 lines with the core down, on both families", func() bool {
		return count(v4, "core-down-") == 20 && count(v6, "core-down-") == 20
	})
	es, err := logd.NewClient(sock).Read(context.Background(), logd.Filter{Actions: []string{"disk"}, Text: "core-down-"})
	if err != nil || len(es) != 20 {
		t.Fatalf("%d of 20 on disk with the core down: %v", len(es), err)
	}
	for _, e := range es {
		if e.Topic != "auth" || e.Program != "sshd" || e.UID == nil || *e.UID != 0 {
			t.Fatalf("%+v", e)
		}
	}
}

// T-APPLY-4 for logging: each setting set through the core, then read back from the config
// flintwall-logd is running, which logd reports itself.
func TestEveryLoggingSetting(t *testing.T) {
	requireLab(t)
	b := newBox(t, "logd")
	sock, _ := startLogd(t, b)
	b.Start()
	x := b.Begin()
	x.Add(logAction, obj{"name": "lab", "target": "remote", "remote": "192.0.2.5", "remote-protocol": "tcp"})
	x.Add(logAction, obj{"name": "mem", "target": "memory"})
	x.Add(logAction, obj{"name": "dsk", "target": "disk", "disk-file-name": "dsk"})
	x.Add(logAction, obj{"name": "tgt", "target": "memory"})
	ruleID := x.Add(logRule, obj{"action": "mem"})
	x.Commit()

	client := logd.NewClient(sock)
	running := func() map[string]any {
		cfg, err := client.GetConfig(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(cfg)
		var m map[string]any
		json.Unmarshal(data, &m)
		return m
	}
	text := func(v any) string {
		switch x := v.(type) {
		case nil:
			return ""
		case []any:
			var s []string
			for _, i := range x {
				s = append(s, fmt.Sprint(i))
			}
			return strings.Join(s, ",")
		case float64:
			return fmt.Sprintf("%.0f", x)
		}
		return fmt.Sprint(v)
	}
	find := func(list any, key, value string) map[string]any {
		items, _ := list.([]any)
		for _, i := range items {
			if m, ok := i.(map[string]any); ok && m[key] == value {
				return m
			}
		}
		return nil
	}
	read := func(how string) string {
		parts := strings.Split(how, ":")
		m := running()
		switch parts[0] {
		case "logd":
			return text(m[parts[1]])
		case "logd-action":
			return text(find(m["actions"], "name", parts[1])[parts[2]])
		case "logd-rule":
			return text(find(m["rules"], "id", ruleID)[parts[1]])
		case "logd-has-action":
			if find(m["actions"], "name", parts[1]) != nil {
				return "yes"
			}
			return "no"
		}
		t.Fatalf("no reader %s", how)
		return ""
	}
	// The readers read what logd runs: what was just committed, and the built-in disk action.
	if got := read("logd-action:lab:remote"); got != "192.0.2.5" {
		t.Fatalf("logd runs remote=%q", got)
	}
	if got := read("logd-has-action:disk"); got != "yes" {
		t.Fatal("the built-in disk action isn't there to be turned off")
	}
	for _, c := range loggingCases {
		selector := ""
		switch c.path {
		case logAction:
			selector = strings.Split(c.read, ":")[1]
		case logRule:
			selector = ruleID
		}
		x := b.Begin()
		fields := obj{c.field: c.value}
		for k, v := range c.also {
			fields[k] = v
		}
		x.Set(c.path, selector, fields)
		x.Commit()
		if got := read(c.read); got != c.want {
			t.Errorf("%s %s=%v: %s reads %q, not %q", c.path, c.field, c.value, c.read, got, c.want)
		}
	}
	// Status says logd runs the running revision's config, which the core gave it.
	st := b.Status(logSettings, "")
	if st["logd"] != "running" || st["config-in-sync"] != true || text(st["config-revision"]) == "0" {
		t.Errorf("status: %v", st)
	}
	if s, err := client.Status(context.Background()); err != nil || !s.FromCore {
		t.Errorf("logd's own status: %+v %v", s, err)
	}
	t.Logf("T-APPLY-4 for logging: %d settings read back", len(loggingCases))
}
