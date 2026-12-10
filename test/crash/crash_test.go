// Package crash kills a real flintwalld process at each step of a commit and restarts
// it (T-APPLY-5, T-SAFE-3). The daemon under test is this test binary re-run with an
// environment variable, using the same daemon.Run that ships, with the fake subsystems.
//
// The fake kernel's state is a file, so it outlives the process just as the real kernel
// outlives flintwalld. Deleting that file is a power cut. Kills come from outside, with
// no chance to clean up: the process reaches a point, reports it, stops there, and
// is killed by the parent.
package crash

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

func TestMain(m *testing.M) {
	if os.Getenv("FLINTWALL_CRASH_ROLE") == "daemon" {
		runDaemon()
		return
	}
	os.Exit(m.Run())
}

// armed says whether reaching the halt point counts yet. A test can get its setup done
// through the same point first, by holding off until it's ready.
func armed(dir string) bool {
	if os.Getenv("FW_ARM_LATER") == "" {
		return true
	}
	_, err := os.Stat(filepath.Join(dir, "armed"))
	return err == nil
}

// runDaemon is the process under test.
func runDaemon() {
	dir := os.Getenv("FW_DIR")
	halt := os.Getenv("FW_HALT")
	k, err := fake.Open(filepath.Join(dir, "kernel.json"))
	if err != nil {
		fmt.Println("FATAL", err)
		os.Exit(2)
	}
	var traceMu sync.Mutex
	trace, err := os.OpenFile(filepath.Join(dir, "trace"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Println("FATAL", err)
		os.Exit(2)
	}
	probe := func(point string) {
		traceMu.Lock()
		fmt.Fprintln(trace, point)
		traceMu.Unlock()
		if point == halt && armed(dir) {
			// Report, then stop for good. The parent kills us here, so everything
			// after this point never happens, as with a crash. A sleep rather than a
			// bare select, which would trip the deadlock detector during boot.
			fmt.Println("HALTED " + point)
			os.Stdout.Sync()
			for {
				time.Sleep(time.Hour)
			}
		}
	}
	for _, f := range strings.Fields(os.Getenv("FW_FAULTS")) {
		parts := strings.SplitN(f, ",", 4)
		kind := map[string]fake.FaultKind{"fail": fake.FailApply, "vanish": fake.Vanish, "silent": fake.SilentDrop}[parts[0]]
		times, _ := strconv.Atoi(parts[3])
		k.Inject(fake.Fault{Kind: kind, KeyPrefix: parts[1], Op: parts[2], Times: times})
	}
	reg, err := testbox.Registry()
	if err != nil {
		fmt.Println("FATAL", err)
		os.Exit(2)
	}
	graceMS, _ := strconv.Atoi(os.Getenv("FW_GRACE_MS"))
	compactBytes, _ := strconv.Atoi(os.Getenv("FW_COMPACT_BYTES"))
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	err = daemon.Run(context.Background(), daemon.Config{
		Root:     filepath.Join(dir, "root"),
		Socket:   filepath.Join(dir, "s"),
		Registry: reg,
		Log:      log,
		Options:  commit.Options{Probe: probe, SafeModeGrace: time.Duration(graceMS) * time.Millisecond, CandidateCompactBytes: compactBytes},
		Subsystems: func(secrets *store.Secrets) ([]recon.Subsystem, error) {
			return fake.New(k, secrets), nil
		},
		OnEngine: func(e *commit.Engine) { k.Hook = e.Probe },
		Identify: func(r *http.Request) (commit.Actor, error) {
			return commit.Actor{User: "alice", Via: "api", Perms: commit.AllPerms()}, nil
		},
		SkipIntegrity: true,
	})
	if err != nil {
		fmt.Println("FATAL", err)
		os.Exit(2)
	}
}

type world struct {
	t      *testing.T
	dir    string
	client *http.Client
	cmd    *exec.Cmd
	lines  chan string
	done   chan struct{}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	// Under the OS temp directory, as a Unix socket's path has a short length limit.
	dir, err := os.MkdirTemp("", "fc")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, dir: dir}
	sock := filepath.Join(dir, "s")
	w.client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		DisableKeepAlives: true,
	}}
	t.Cleanup(func() {
		w.kill()
		if t.Failed() {
			if data, err := os.ReadFile(filepath.Join(dir, "stderr")); err == nil {
				t.Logf("daemon stderr:\n%s", tail(data))
			}
		}
		removeAll(dir)
	})
	return w
}

func tail(b []byte) []byte {
	if len(b) > 4000 {
		return b[len(b)-4000:]
	}
	return b
}

// removeAll retries, as Windows can take a moment to release a killed process's files.
func removeAll(dir string) {
	for range 40 {
		if os.RemoveAll(dir) == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// start runs the daemon. With halt set, it stops at that point instead of finishing.
func (w *world) start(halt string, env ...string) {
	w.t.Helper()
	if w.cmd != nil {
		w.t.Fatal("the daemon is already running")
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "FLINTWALL_CRASH_ROLE=daemon", "FW_DIR="+w.dir, "FW_HALT="+halt)
	cmd.Env = append(cmd.Env, env...)
	stderr, err := os.OpenFile(filepath.Join(w.dir, "stderr"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		w.t.Fatal(err)
	}
	defer stderr.Close()
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.cmd = cmd
	w.lines = make(chan string, 16)
	w.done = make(chan struct{})
	lines, done := w.lines, w.done
	go func() {
		defer close(done)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
}

// waitUp waits until the API answers. It's only up after recovery has finished.
func (w *world) waitUp() {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case line, ok := <-w.lines:
			if !ok {
				w.t.Fatalf("the daemon exited during startup")
			}
			if strings.HasPrefix(line, "FATAL") {
				w.t.Fatalf("the daemon failed: %s", line)
			}
		default:
		}
		res, err := w.client.Get("http://flintwall/rest/status")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.t.Fatal("the daemon didn't come up")
}

// waitHalted waits for the process to report reaching a point.
func (w *world) waitHalted(point string) {
	w.t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		select {
		case line, ok := <-w.lines:
			if !ok {
				w.t.Fatalf("the daemon exited without reaching %s", point)
			}
			if line == "HALTED "+point {
				return
			}
			if strings.HasPrefix(line, "FATAL") {
				w.t.Fatalf("the daemon failed: %s", line)
			}
		case <-timeout:
			w.t.Fatalf("the daemon never reached %s", point)
		}
	}
}

// kill is SIGKILL on Linux and TerminateProcess on Windows: no chance to clean up.
func (w *world) kill() {
	if w.cmd == nil {
		return
	}
	w.cmd.Process.Kill()
	<-w.done
	err := w.cmd.Wait()
	if err == nil {
		w.t.Errorf("the daemon exited cleanly: it should have been killed")
	}
	if w.cmd.ProcessState.ExitCode() == 0 {
		w.t.Errorf("a killed process should not exit 0")
	}
	w.cmd = nil
}

type reply struct {
	status int
	body   []byte
}

func (r reply) obj(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("not JSON: %v: %s", err, r.body)
	}
	return m
}

func (w *world) call(method, path string, body any, headers map[string]string) reply {
	w.t.Helper()
	r, err := w.try(method, path, body, headers)
	if err != nil {
		w.t.Fatalf("%s %s: %v", method, path, err)
	}
	return r
}

func (w *world) try(method, path string, body any, headers map[string]string) (reply, error) {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return reply{}, err
		}
		rd = strings.NewReader(string(data))
	}
	req, err := http.NewRequest(method, "http://flintwall"+path, rd)
	if err != nil {
		return reply{}, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := w.client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	return reply{res.StatusCode, data}, err
}

func (w *world) candidate() string {
	w.t.Helper()
	r := w.call("POST", "/rest/candidate", map[string]any{}, nil)
	if r.status != 201 {
		w.t.Fatalf("%d %s", r.status, r.body)
	}
	return r.obj(w.t)["id"].(string)
}

func cand(id string) map[string]string { return map[string]string{api.HeaderCandidate: id} }

// stage makes writes in a new candidate, and returns it.
func (w *world) stage(writes []write) string {
	w.t.Helper()
	c := w.candidate()
	for _, wr := range writes {
		r := w.call(wr.method, wr.path, wr.body, cand(c))
		if r.status >= 300 {
			w.t.Fatalf("%s %s: %d %s", wr.method, wr.path, r.status, r.body)
		}
	}
	return c
}

type write struct {
	method string
	path   string
	body   map[string]any
}

// commitInBackground starts a commit whose client may never hear back, as the daemon
// can die under it.
func (w *world) commitInBackground(c string, headers map[string]string) {
	h := cand(c)
	for k, v := range headers {
		h[k] = v
	}
	go func() { _, _ = w.try("POST", "/rest/commit", map[string]any{"message": "under test"}, h) }()
}

func (w *world) mustCommit(c string, headers map[string]string) {
	w.t.Helper()
	h := cand(c)
	for k, v := range headers {
		h[k] = v
	}
	r := w.call("POST", "/rest/commit", map[string]any{"message": "setup"}, h)
	if r.status != 200 {
		w.t.Fatalf("commit: %d %s", r.status, r.body)
	}
}

func (w *world) kernelFile() string { return filepath.Join(w.dir, "kernel.json") }

type kernelDoc struct {
	Boot    int                  `json:"boot"`
	Objects map[string]*fake.Obj `json:"objects"`
	Log     []fake.LogEntry      `json:"log"`
}

// readKernel reads the kernel's file directly: what's really there, not what the daemon
// says. The position attribute is left out, as it's random by design.
func (w *world) readKernel() kernelDoc {
	w.t.Helper()
	var doc kernelDoc
	var data []byte
	var err error
	for range 100 {
		if data, err = os.ReadFile(w.kernelFile()); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		w.t.Fatal(err)
	}
	return doc
}

func (w *world) dump() map[string]map[string]string {
	w.t.Helper()
	out := map[string]map[string]string{}
	for k, o := range w.readKernel().Objects {
		attrs := maps.Clone(o.Attrs)
		delete(attrs, "order")
		out[k] = attrs
	}
	return out
}

func (w *world) expectKernel(want map[string]map[string]string) {
	w.t.Helper()
	got := w.dump()
	if testbox.Dump(got) != testbox.Dump(want) {
		w.t.Errorf("the kernel isn't exactly what this revision should give\n got:\n%s\nwant:\n%s", testbox.Dump(got), testbox.Dump(want))
	}
}

// The two states the scenario can end in. Written out by hand from what the commit asks
// for, not derived from the code under test.
func wantRev1() map[string]map[string]string {
	return map[string]map[string]string{
		"link/wan0":             {"mtu": "1500", "speed": "auto", "vlan": "0"},
		"tunnel/tun0":           {"parent": "link/wan0", "endpoint": "[2001:db8::2]:51820"},
		"route/2001:db8:1::/48": {"via": "tunnel/tun0", "distance": "10"},
		"route/198.51.100.0/24": {"via": "tunnel/tun0", "distance": "10"},
		"daemon/main":           {"log-level": "info", "listen": "[2001:db8::53]:53", "timeout": "30s", "buffer": "65536", "rate": "100000000"},
	}
}

func wantRev2() map[string]map[string]string {
	return map[string]map[string]string{
		"link/wan0":             {"mtu": "1400", "speed": "auto", "vlan": "0"},
		"link/lan0":             {"mtu": "1500", "speed": "auto", "vlan": "0"},
		"tunnel/tun0":           {"parent": "link/wan0", "endpoint": "[2001:db8::2]:51820"},
		"tunnel/tun1":           {"parent": "link/lan0", "endpoint": "[2001:db8::3]:51820"},
		"route/2001:db8:2::/48": {"via": "tunnel/tun1", "distance": "10"},
		"route/198.51.100.0/24": {"via": "tunnel/tun0", "distance": "10"},
		"table/1000":            {"terminal": "blackhole"},
		"rule/p1":               {"mark": "4096", "action": "lookup", "table": "table/1000"},
		"daemon/main":           {"log-level": "debug", "listen": "[2001:db8::53]:53", "timeout": "30s", "buffer": "65536", "rate": "100000000"},
	}
}

func (w *world) setupRev1() {
	w.t.Helper()
	c := w.stage([]write{
		{"POST", "/rest/test/link", map[string]any{"name": "wan0"}},
		{"POST", "/rest/test/tunnel", map[string]any{"name": "tun0", "parent": "wan0", "peer-endpoint": "[2001:DB8::2]:51820"}},
		{"POST", "/rest/test/route", map[string]any{"dst": "2001:DB8:1::/48", "via": "tun0"}},
		{"POST", "/rest/test/route", map[string]any{"dst": "198.51.100.0/24", "via": "tun0"}},
	})
	w.mustCommit(c, nil)
}

// stageRev2 touches every subsystem, with creations, changes and removals, so a commit
// has steps in both the forward and reverse passes.
func (w *world) stageRev2() string {
	w.t.Helper()
	return w.stage([]write{
		{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}},
		{"POST", "/rest/test/link", map[string]any{"name": "lan0"}},
		{"POST", "/rest/test/tunnel", map[string]any{"name": "tun1", "parent": "lan0", "peer-endpoint": "[2001:db8:0::3]:51820"}},
		{"POST", "/rest/test/route", map[string]any{"dst": "2001:db8:2::/48", "via": "tun1"}},
		{"DELETE", "/rest/test/route/" + url.PathEscape("2001:db8:1::/48"), nil},
		{"POST", "/rest/test/policy", map[string]any{"name": "p1", "action": "lookup"}},
		{"PATCH", "/rest/test/daemon", map[string]any{"log-level": "debug"}},
	})
}

// tracePoints runs a scenario with nothing killed, and returns the probe points it
// passed through with the given prefix, so the kill matrix can't miss one, including any
// added later. The point list comes from the code, and the tests below require the
// outcome for each to be one of the two hand-written states.
func tracePoints(t *testing.T, prefix string, env []string, run func(w *world)) []string {
	t.Helper()
	w := newWorld(t)
	w.start("", env...)
	w.waitUp()
	w.setupRev1()
	if err := os.Truncate(filepath.Join(w.dir, "trace"), 0); err != nil {
		t.Fatal(err)
	}
	run(w)
	w.kill()
	data, err := os.ReadFile(filepath.Join(w.dir, "trace"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) && !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out
}

func (w *world) status() map[string]any {
	w.t.Helper()
	return w.call("GET", "/rest/status", nil, nil).obj(w.t)
}

// settled checks what must hold after any recovery, and returns the running revision.
func (w *world) settled() int {
	w.t.Helper()
	st := w.status()
	if st["in-flight"] != nil {
		w.t.Errorf("a commit is still in flight after recovery: %v", st)
	}
	if st["safe-mode"] != nil || st["confirm"] != nil {
		w.t.Errorf("a guard is still held after recovery: %v", st)
	}
	if a, _ := st["alarms"].([]any); len(a) != 0 {
		w.t.Errorf("recovery shouldn't raise an alarm: %v", a)
	}
	v := w.call("GET", "/rest/history/verify", nil, nil).obj(w.t)
	if v["ok"] != true {
		w.t.Errorf("a hash chain is broken after a crash: %v", v)
	}
	return int(st["running"].(float64))
}

func (w *world) auditEvents() []map[string]any {
	w.t.Helper()
	list, _ := w.call("GET", "/rest/audit", nil, nil).obj(w.t)["entries"].([]any)
	out := make([]map[string]any, len(list))
	for i, e := range list {
		out[i] = e.(map[string]any)
	}
	return out
}

func (w *world) hasAudit(event string, commitID int) bool {
	w.t.Helper()
	return slices.ContainsFunc(w.auditEvents(), func(e map[string]any) bool {
		c, _ := e["commit-id"].(float64)
		return e["event"] == event && int(c) == commitID
	})
}

// A further commit works, so recovery left the box usable: a positive control on every
// case, as a box that's merely stopped would pass the other checks.
func (w *world) stillWorks() {
	w.t.Helper()
	c := w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"alias": "after-crash"}}})
	w.mustCommit(c, nil)
	if o := w.readKernel().Objects["link/wan0"]; o == nil || o.Attrs["alias"] != "after-crash" {
		w.t.Errorf("a commit after recovery didn't reach the kernel: %+v", o)
	}
}

// T-APPLY-5: kill the daemon at each step of apply, in turn. On restart, the box must
// finish the commit or revert. Which of the two is written down per point.
func TestKillAtEachStepOfApply(t *testing.T) {
	points := tracePoints(t, "commit:", nil, func(w *world) {
		w.mustCommit(w.stageRev2(), nil)
	})
	// The list comes from the code, so check it's really the whole pipeline: if the
	// trace were empty or short, every case below would pass by testing nothing.
	for _, want := range []string{
		"commit:record:before", "commit:record:after", "commit:guard:after",
		"commit:apply:forward:fake-link:before", "commit:op:update:link/wan0:before", "commit:op:update:link/wan0:after",
		"commit:op:create:link/lan0:after", "commit:apply:forward:fake-tunnel:after", "commit:apply:forward:fake-route:before",
		"commit:op:create:table/1000:after", "commit:op:create:rule/p1:before", "commit:op:restart:daemon/main:before",
		"commit:apply:reverse:fake-route:before", "commit:op:delete:route/2001:db8:1::/48:after",
		"commit:verify:before", "commit:verify:after", "commit:outcome:before", "commit:outcome:after",
	} {
		if !slices.Contains(points, want) {
			t.Errorf("the trace lacks %s: %v", want, points)
		}
	}
	t.Logf("killing at %d points", len(points))
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.start("")
			w.waitUp()
			w.setupRev1()
			w.kill()

			w.start(point)
			w.waitUp()
			c := w.stageRev2()
			w.commitInBackground(c, nil)
			w.waitHalted(point)
			w.kill()

			w.start("")
			w.waitUp()
			running := w.settled()

			// Before the record there's nothing to recover, and the commit never
			// happened. After it, boot finishes what was started.
			switch point {
			case "commit:expect:before", "commit:record:before":
				if running != 1 {
					t.Errorf("nothing was recorded, so running should stay at 1: %d", running)
				}
				if h := w.call("GET", "/rest/history/2", nil, nil); h.status != 404 {
					t.Errorf("no record should exist: %d %s", h.status, h.body)
				}
				w.expectKernel(wantRev1())
				// The candidate survives, so the work isn't lost.
				w.mustCommit(c, nil)
				w.expectKernel(wantRev2())
			default:
				if running != 2 {
					t.Errorf("the record was written, so boot should finish it: running %d", running)
				}
				w.expectKernel(wantRev2())
				if h := w.call("GET", "/rest/history/2", nil, nil).obj(t); h["status"] != "applied" {
					t.Errorf("%v", h)
				}
				if !w.hasAudit("commit.applied", 2) {
					t.Error("the audit log doesn't record the commit finishing")
				}
				if r := w.call("GET", "/rest/candidate", nil, nil).obj(t)["candidates"].([]any); len(r) != 0 {
					t.Errorf("the finished commit's candidate should be gone: %v", r)
				}
			}
			w.stillWorks()
		})
	}
}

// A kill during recovery itself: the first restart is killed at each of its own steps.
// The commit is tried again up to a limit, then given up on, and either way the box
// ends in one of the two exact states, never a mix.
func TestKillDuringRecovery(t *testing.T) {
	const firstKill = "commit:apply:forward:fake-tunnel:before"
	// Which points does a recovery from this crash pass through?
	w0 := newWorld(t)
	w0.start("")
	w0.waitUp()
	w0.setupRev1()
	w0.kill()
	w0.start(firstKill)
	w0.waitUp()
	w0.commitInBackground(w0.stageRev2(), nil)
	w0.waitHalted(firstKill)
	w0.kill()
	if err := os.Truncate(filepath.Join(w0.dir, "trace"), 0); err != nil {
		t.Fatal(err)
	}
	w0.start("")
	w0.waitUp()
	data, err := os.ReadFile(filepath.Join(w0.dir, "trace"))
	if err != nil {
		t.Fatal(err)
	}
	var points []string
	for _, l := range strings.Split(string(data), "\n") {
		if l != "" && !slices.Contains(points, l) {
			points = append(points, l)
		}
	}
	if !slices.Contains(points, "boot:outcome:after") || !slices.Contains(points, "boot:verify:before") {
		t.Fatalf("recovery should pass through its own steps: %v", points)
	}
	t.Logf("killing recovery at %d points", len(points))
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.start("")
			w.waitUp()
			w.setupRev1()
			w.kill()
			w.start(firstKill)
			w.waitUp()
			w.commitInBackground(w.stageRev2(), nil)
			w.waitHalted(firstKill)
			w.kill()

			// The API must stay shut until recovery is done.
			w.start(point)
			w.waitHalted(point)
			if _, err := w.try("GET", "/rest/status", nil, nil); err == nil {
				t.Error("the API answered during recovery")
			}
			w.kill()

			w.start("")
			w.waitUp()
			switch w.settled() {
			case 1:
				w.expectKernel(wantRev1())
				if h := w.call("GET", "/rest/history/2", nil, nil).obj(t); h["status"] != "interrupted" {
					t.Errorf("%v", h)
				}
			case 2:
				w.expectKernel(wantRev2())
			default:
				t.Errorf("running is neither revision: %v", w.status())
			}
			w.stillWorks()
		})
	}
}

// A commit that kills the daemon every time must not become a boot loop.
func TestCommitThatAlwaysKillsTheDaemonIsGivenUpOn(t *testing.T) {
	const op = "op:create:link/lan0:before"
	w := newWorld(t)
	w.start("")
	w.waitUp()
	w.setupRev1()
	w.kill()
	w.start("commit:" + op)
	w.waitUp()
	w.commitInBackground(w.stageRev2(), nil)
	w.waitHalted("commit:" + op)
	w.kill()
	// The first restart tries again, and dies in the same place.
	w.start("boot:" + op)
	w.waitHalted("boot:" + op)
	w.kill()
	// The next gives up, and comes back at the old revision.
	w.start("boot:" + op)
	w.waitUp()
	if running := w.settled(); running != 1 {
		t.Errorf("running: %d", running)
	}
	w.expectKernel(wantRev1())
	h := w.call("GET", "/rest/history/2", nil, nil).obj(t)
	if h["status"] != store.Interrupted || !strings.Contains(h["reason"].(string), "2 times") {
		t.Errorf("%v", h)
	}
	if !w.hasAudit("commit.interrupted", 2) {
		t.Error("giving up wasn't audited")
	}
}

// A commit that fails verify reverts, and a kill anywhere in that revert still ends at
// the old revision: the decision to revert was recorded, so boot carries on with it.
func TestKillDuringAFailedCommitsRevert(t *testing.T) {
	// It fails late, at verify, so there's plenty for the revert to undo.
	faults := "FW_FAULTS=vanish,route/2001:db8:2::/48,create,1"
	points := tracePoints(t, "revert:", []string{faults}, func(w *world) {
		c := w.stageRev2()
		r := w.call("POST", "/rest/commit", map[string]any{}, cand(c))
		if r.status != 500 || r.obj(t)["status"] != commit.StatusReverted {
			t.Fatalf("the fault should make this revert: %d %s", r.status, r.body)
		}
	})
	for _, want := range []string{"revert:journal:after", "revert:outcome:before", "revert:apply:reverse:fake-link:after", "revert:op:delete:link/lan0:after", "revert:op:update:link/wan0:after"} {
		if !slices.Contains(points, want) {
			t.Fatalf("the revert should pass through %s: %v", want, points)
		}
	}
	t.Logf("killing a revert at %d points", len(points))
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.start("")
			w.waitUp()
			w.setupRev1()
			w.kill()
			w.start(point, faults)
			w.waitUp()
			c := w.stageRev2()
			w.commitInBackground(c, nil)
			w.waitHalted(point)
			w.kill()
			w.start("")
			w.waitUp()
			if running := w.settled(); running != 1 {
				t.Errorf("a commit that failed verify must not finish on restart: running %d", running)
			}
			w.expectKernel(wantRev1())
			if h := w.call("GET", "/rest/history/2", nil, nil).obj(t); h["status"] == store.Applied {
				t.Errorf("%v", h)
			}
			w.stillWorks()
		})
	}
}

// T-SAFE-3: power loss with safe mode on. Boot resolves to the checkpoint before
// anything else is applied.
func TestPowerLossWithSafeModeOn(t *testing.T) {
	points := tracePoints(t, "commit:", nil, func(w *world) {
		sess := w.safeModeOn()
		c := w.stageRev2()
		w.mustCommit(c, sess)
	})
	// Plus a crash with nothing in flight at all: after two complete commits.
	points = append(points, "")

	for _, power := range []bool{false, true} {
		mode := "crash"
		if power {
			mode = "power"
		}
		for _, point := range points {
			name := point
			if name == "" {
				name = "nothing-in-flight"
			}
			t.Run(mode+"/"+name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				w.start(point, "FW_ARM_LATER=1")
				w.waitUp()
				w.setupRev1()
				sess := w.safeModeOn()
				w.mustCommit(w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1300}}}), sess)
				w.expectKernelAttr("link/wan0", "mtu", "1300")
				if point != "" {
					w.arm()
					w.commitInBackground(w.stageRev2(), sess)
					w.waitHalted(point)
				}
				w.kill()

				if power {
					if err := os.Remove(w.kernelFile()); err != nil {
						t.Fatal(err)
					}
				}
				w.start("")
				w.waitUp()
				w.settled()

				// Exactly the checkpoint's state.
				w.expectKernel(wantRev1())

				// And nothing else on the way: in everything the kernel did since boot,
				// no value from a commit made under the guard appears. Removing what such a
				// commit left is fine, and is the point. After a power cut the kernel
				// started empty, so this is everything it has ever done.
				doc := w.readKernel()
				for _, e := range doc.Log {
					if e.Boot != doc.Boot || e.Op == "delete" || e.Op == "cascade-delete" {
						continue
					}
					if e.Attrs["mtu"] == "1300" || e.Attrs["mtu"] == "1400" || e.Attrs["log-level"] == "debug" ||
						e.Key == "link/lan0" || e.Key == "tunnel/tun1" {
						t.Errorf("boot applied something from after the checkpoint: %+v", e)
					}
				}
				if power && len(doc.Log) == 0 {
					t.Error("control: the kernel should have been rebuilt")
				}

				// The revert is on record as a commit of its own, unless the checkpoint
				// was already what's running.
				h := w.call("GET", "/rest/history?limit=1", nil, nil).obj(t)["commits"].([]any)[0].(map[string]any)
				if h["source"] != store.SourceSafeModeRevert {
					t.Errorf("the newest commit should be the revert: %v", h)
				}
				if h["status"] != store.Applied {
					t.Errorf("%v", h)
				}
				if !w.hasAudit("safe-mode.reverted", 1) {
					t.Error("not audited")
				}
				w.stillWorks()
			})
		}
	}
}

// A kill during the safe-mode revert at boot, at each of its steps.
func TestKillDuringSafeModeRevertAtBoot(t *testing.T) {
	prepare := func(w *world) {
		w.start("")
		w.waitUp()
		w.setupRev1()
		sess := w.safeModeOn()
		w.mustCommit(w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1300}}}), sess)
		w.kill()
	}
	w0 := newWorld(t)
	prepare(w0)
	if err := os.Truncate(filepath.Join(w0.dir, "trace"), 0); err != nil {
		t.Fatal(err)
	}
	w0.start("")
	w0.waitUp()
	data, err := os.ReadFile(filepath.Join(w0.dir, "trace"))
	if err != nil {
		t.Fatal(err)
	}
	var points []string
	for _, l := range strings.Split(string(data), "\n") {
		if l != "" && !slices.Contains(points, l) {
			points = append(points, l)
		}
	}
	if !slices.Contains(points, "revert:record:after") || !slices.Contains(points, "revert:op:update:link/wan0:after") {
		t.Fatalf("the revert should pass through its steps: %v", points)
	}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			prepare(w)
			w.start(point)
			w.waitHalted(point)
			if _, err := w.try("GET", "/rest/status", nil, nil); err == nil {
				t.Error("the API answered before safe mode was resolved")
			}
			w.kill()
			w.start("")
			w.waitUp()
			w.settled()
			w.expectKernel(wantRev1())
			w.stillWorks()
		})
	}
}

// arm makes the halt point count from now on, for a daemon started with FW_ARM_LATER.
func (w *world) arm() {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, "armed"), nil, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) expectKernelAttr(key, attr, want string) {
	w.t.Helper()
	o := w.readKernel().Objects[key]
	if o == nil || o.Attrs[attr] != want {
		w.t.Errorf("%s %s: %+v, want %s", key, attr, o, want)
	}
}

// safeModeOn starts a session and holds safe mode, with the grace period long enough
// that only a restart can end it.
func (w *world) safeModeOn() map[string]string {
	w.t.Helper()
	r := w.call("POST", "/rest/session", map[string]any{}, nil)
	if r.status != 201 {
		w.t.Fatalf("%d %s", r.status, r.body)
	}
	h := map[string]string{api.HeaderSession: r.obj(w.t)["id"].(string)}
	if r := w.call("POST", "/rest/safe-mode", map[string]any{"action": "on", "timeout": "1h"}, h); r.status != 200 {
		w.t.Fatalf("%d %s", r.status, r.body)
	}
	go func() {
		// Keep it alive for the length of the scenario.
		for range 600 {
			if _, err := w.try("POST", "/rest/safe-mode/heartbeat", map[string]any{}, h); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	return h
}

// T-SAFE-7 in a real process, in real time: rehearsed, not assumed.
func TestConfirmExpiresInARealProcess(t *testing.T) {
	w := newWorld(t)
	w.start("")
	w.waitUp()
	w.setupRev1()
	c := w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}}})
	r := w.call("POST", "/rest/commit", map[string]any{"confirm": "1s"}, cand(c))
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	w.expectKernelAttr("link/wan0", "mtu", "1400")
	w.waitGuardGone(10 * time.Second)
	w.settled()
	w.expectKernel(wantRev1())
	h := w.call("GET", "/rest/history?limit=1", nil, nil).obj(t)["commits"].([]any)[0].(map[string]any)
	if h["source"] != store.SourceConfirmRevert || h["rev"] != float64(3) {
		t.Errorf("%v", h)
	}
}

func TestConfirmedCommitStaysInARealProcess(t *testing.T) {
	w := newWorld(t)
	w.start("")
	w.waitUp()
	w.setupRev1()
	c := w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}}})
	if r := w.call("POST", "/rest/commit", map[string]any{"confirm": "1s"}, cand(c)); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := w.call("POST", "/rest/commit/confirm", map[string]any{}, nil); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	time.Sleep(1500 * time.Millisecond)
	w.expectKernelAttr("link/wan0", "mtu", "1400")
}

func TestKillWithConfirmPending(t *testing.T) {
	points := tracePoints(t, "commit:", nil, func(w *world) {
		c := w.stageRev2()
		r := w.call("POST", "/rest/commit", map[string]any{"confirm": "20m"}, cand(c))
		if r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	})
	points = append(points, "") // nothing in flight: applied, and not yet confirmed
	for _, point := range points {
		name := point
		if name == "" {
			name = "unconfirmed"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.start("")
			w.waitUp()
			w.setupRev1()
			w.kill()
			w.start(point)
			w.waitUp()
			c := w.stageRev2()
			if point == "" {
				if r := w.call("POST", "/rest/commit", map[string]any{"confirm": "20m"}, cand(c)); r.status != 200 {
					t.Fatalf("%d %s", r.status, r.body)
				}
			} else {
				go func() { _, _ = w.try("POST", "/rest/commit", map[string]any{"confirm": "20m"}, cand(c)) }()
				w.waitHalted(point)
			}
			w.kill()
			w.start("")
			w.waitUp()
			w.settled()
			// Unconfirmed means not trusted, so it never comes back, whatever the kill hit.
			w.expectKernel(wantRev1())
			w.stillWorks()
		})
	}
}

// A lost session in a real process: the connection holding the guard closes, because its
// client was killed, and after the grace period everything since the checkpoint reverts.
func TestLosingTheSessionRevertsInARealProcess(t *testing.T) {
	w := newWorld(t)
	w.start("", "FW_GRACE_MS=500")
	w.waitUp()
	w.setupRev1()
	r := w.call("POST", "/rest/session", map[string]any{}, nil)
	h := map[string]string{api.HeaderSession: r.obj(t)["id"].(string)}
	if r := w.call("POST", "/rest/safe-mode", map[string]any{"action": "on"}, h); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://flintwall/rest/session/attach", nil)
	req.Header.Set(api.HeaderSession, h[api.HeaderSession])
	res, err := w.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buf := make([]byte, 32)
	if _, err := res.Body.Read(buf); err != nil {
		t.Fatal(err)
	}

	w.mustCommit(w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}}}), h)
	w.mustCommit(w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1300}}}), h)

	// Well past the grace period, with the connection open, nothing happens.
	time.Sleep(1200 * time.Millisecond)
	w.expectKernelAttr("link/wan0", "mtu", "1300")

	cancel() // the path dies
	w.waitGuardGone(15 * time.Second)
	w.settled()
	w.expectKernel(wantRev1())
}

// waitGuardGone waits for a revert to finish: the guard comes off last, once everything
// else is done.
func (w *world) waitGuardGone(d time.Duration) {
	w.t.Helper()
	waitFor(w.t, d, func() bool {
		st := w.status()
		return st["safe-mode"] == nil && st["confirm"] == nil
	})
}

func waitFor(t *testing.T, d time.Duration, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %s", d)
}

// Kills at moments nobody chose, while commits run. Whatever revision the box says is
// running, the kernel has to match it exactly.
func TestKillAtRandomMoments(t *testing.T) {
	rounds := 25
	if testing.Short() {
		rounds = 5
	}
	r := rand.New(rand.NewPCG(11, 13))
	w := newWorld(t)
	w.start("")
	w.waitUp()
	w.setupRev1()
	next := 1000
	for round := range rounds {
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				next++
				mtu := next
				c, err := w.try("POST", "/rest/candidate", map[string]any{}, nil)
				if err != nil || c.status != 201 {
					return
				}
				var info struct {
					ID string `json:"id"`
				}
				if json.Unmarshal(c.body, &info) != nil {
					return
				}
				if _, err := w.try("PATCH", "/rest/test/link/wan0", map[string]any{"mtu": mtu}, cand(info.ID)); err != nil {
					return
				}
				if _, err := w.try("POST", "/rest/commit", map[string]any{}, cand(info.ID)); err != nil {
					return
				}
			}
		}()
		time.Sleep(time.Duration(r.IntN(120)) * time.Millisecond)
		w.kill()
		cancel()
		wg.Wait()

		w.start("")
		w.waitUp()
		w.settled()
		row := w.call("GET", "/rest/test/link/wan0", nil, nil).obj(t)
		want := "1500"
		if m, ok := row["mtu"].(float64); ok {
			want = strconv.Itoa(int(m))
		}
		if o := w.readKernel().Objects["link/wan0"]; o == nil || o.Attrs["mtu"] != want {
			t.Fatalf("round %d: running says mtu %s, and the kernel has %+v", round, want, o)
		}
	}
	// At least one commit landed across the run, or nothing was tested.
	if w.status()["running"].(float64) < 3 {
		t.Errorf("hardly any commits landed: %v", w.status())
	}
	if a := w.auditEvents(); len(a) == 0 {
		t.Error("no audit entries")
	}
}

// T-SECRET-1 across a crash: a kill can't leave a secret behind in a temp file or a log.
func TestPlantedSecretSurvivesAKillWithoutLeaking(t *testing.T) {
	const planted = "PLANTED-crash-secret-5c1d0e"
	w := newWorld(t)
	w.start("")
	w.waitUp()
	w.setupRev1()
	w.kill()
	const point = "commit:op:peer-reset:tunnel/tun0:after"
	w.start(point)
	w.waitUp()
	c := w.stage([]write{{"PATCH", "/rest/test/tunnel/tun0", map[string]any{"peer-key": planted}}})
	w.commitInBackground(c, nil)
	w.waitHalted(point)
	w.kill()
	w.start("")
	w.waitUp()
	w.settled()
	o := w.readKernel().Objects["tunnel/tun0"]
	if o == nil || o.Attrs["key-hash"] != fake.KeyHash([]byte(planted)) {
		t.Fatalf("control: the right key should have reached the kernel: %+v", o)
	}
	w.kill()
	err := filepath.WalkDir(w.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "s" {
			return err // the socket isn't a file to read
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), planted) {
			t.Errorf("the secret is in %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A confirm revert caught by a crash under safe mode goes to an intermediate revision.
// Boot must go straight to the checkpoint, without that revision reaching the kernel.
func TestCrashDuringConfirmRevertUnderSafeMode(t *testing.T) {
	const point = "revert:op:update:link/wan0:before"
	w := newWorld(t)
	w.start(point, "FW_ARM_LATER=1")
	w.waitUp()
	w.setupRev1()
	sess := w.safeModeOn()
	w.mustCommit(w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}}}), sess)
	w.arm()
	c := w.stage([]write{{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1300}}})
	h := cand(c)
	for k, v := range sess {
		h[k] = v
	}
	if r := w.call("POST", "/rest/commit", map[string]any{"confirm": "1s"}, h); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	w.waitHalted(point) // the confirm timer ran out, and its revert has started
	w.kill()
	w.start("")
	w.waitUp()
	w.settled()
	w.expectKernel(wantRev1())
	doc := w.readKernel()
	for _, e := range doc.Log {
		if e.Boot == doc.Boot && e.Attrs["mtu"] == "1400" {
			t.Errorf("boot applied the intermediate revision on the way: %+v", e)
		}
	}
	w.stillWorks()
}

// candidateSeen is what a client sees of a candidate: its pending count, its digest and its diff.
func (w *world) candidateSeen(c string) (pending int, digest, rows string) {
	w.t.Helper()
	r := w.call("GET", "/rest/candidate/"+c, nil, nil)
	if r.status != 200 {
		return -1, "", string(r.body)
	}
	info := r.obj(w.t)
	if in, ok := info["candidate"].(map[string]any); ok {
		info = in
	}
	d := w.call("GET", "/rest/diff", nil, cand(c))
	n, _ := info["pending"].(float64)
	dg, _ := info["digest"].(string)
	return int(n), dg, string(d.body)
}

// The edits a candidate gets before the one a test kills or tears: both families.
var journalEdits = []write{
	{"PATCH", "/rest/test/link/wan0", map[string]any{"mtu": 1400}},
	{"POST", "/rest/test/route", map[string]any{"dst": "2001:db8:2::/48", "via": "tun0"}},
	{"POST", "/rest/test/route", map[string]any{"dst": "198.51.100.128/25", "via": "tun0"}},
}

// The edit that is killed or torn, and the kernel object it makes once committed.
var (
	journalLast   = write{"POST", "/rest/test/route", map[string]any{"dst": "203.0.113.0/24", "via": "tun0"}}
	journalLastIn = "route/203.0.113.0/24"
)

// committedWith commits the candidate and checks the kernel holds the earlier edits, of both families,
// and the last one or not: the positive control that what was read back is a real candidate.
func (w *world) committedWith(c string, lastKept bool) {
	w.t.Helper()
	w.mustCommit(c, nil)
	k := w.readKernel().Objects
	for _, key := range []string{"route/2001:db8:2::/48", "route/198.51.100.128/25"} {
		if k[key] == nil {
			w.t.Errorf("an earlier edit was lost: no %s in the kernel", key)
		}
	}
	if o := k["link/wan0"]; o == nil || o.Attrs["mtu"] != "1400" {
		w.t.Errorf("an earlier edit was lost: link/wan0 is %+v", o)
	}
	if got := k[journalLastIn] != nil; got != lastKept {
		w.t.Errorf("%s in the kernel: %v, want %v", journalLastIn, got, lastKept)
	}
}

// T-COMMIT-6: a kill at each point of saving a candidate edit (A-2094): the edit is kept when the kill comes after
// its record, or the rewrite of the file, is on disk, and not when before. Every earlier edit is kept
// either way, the candidate reads the same as one that never saw the edit (or one that finished it),
// and it commits.
func TestKillDuringACandidateEdit(t *testing.T) {
	for _, tc := range []struct {
		point, compact string
		kept           bool
	}{
		{"candidate:append:before", "", false},
		{"candidate:append:after", "", true},
		{"candidate:compact:before", "-1", false}, // -1: every edit rewrites the file
		{"candidate:compact:after", "-1", true},
	} {
		t.Run(tc.point, func(t *testing.T) {
			t.Parallel()
			env := []string{"FW_ARM_LATER=1", "FW_COMPACT_BYTES=" + tc.compact}
			w := newWorld(t)
			w.start(tc.point, env...)
			w.waitUp()
			w.setupRev1()
			c := w.stage(journalEdits)
			wantN, wantD, _ := w.candidateSeen(c)
			w.arm()
			go func() { _, _ = w.try(journalLast.method, journalLast.path, journalLast.body, cand(c)) }()
			w.waitHalted(tc.point)
			w.kill()

			w.start("", env...)
			w.waitUp()
			n, d, rows := w.candidateSeen(c)
			has := strings.Contains(rows, "203.0.113.0/24")
			switch {
			case tc.kept && (n != wantN+1 || !has || d == wantD):
				t.Errorf("the edit was on disk, so it should be kept: %d changes (want %d), in the diff %v, digest %s (before it %s)", n, wantN+1, has, d, wantD)
			case !tc.kept && (n != wantN || has || d != wantD):
				t.Errorf("the edit never reached the disk, so the candidate should be as before it: %d changes (want %d), in the diff %v, digest %s (want %s)", n, wantN, has, d, wantD)
			}
			for _, v := range []string{"2001:db8:2::/48", "198.51.100.128/25"} {
				if !strings.Contains(rows, v) {
					t.Errorf("an earlier edit is missing from the diff: %s", v)
				}
			}
			w.settled()
			w.committedWith(c, tc.kept)
		})
	}
}

// T-SAFE-3's case for a candidate: power is lost as an edit's record is being written, so the file ends
// part-way through it (the client never had a reply). The candidate comes back as it was before that
// edit, with every earlier edit, and is not reported damaged; the next edit after it is kept across
// another restart, so the torn bytes were cut away first; and it commits. The control is the same file
// untorn, which keeps the edit.
func TestPowerLossTearsTheLastCandidateRecord(t *testing.T) {
	for _, torn := range []bool{true, false} {
		t.Run(map[bool]string{true: "torn", false: "control"}[torn], func(t *testing.T) {
			t.Parallel()
			const point = "candidate:append:after"
			w := newWorld(t)
			w.start(point, "FW_ARM_LATER=1")
			w.waitUp()
			w.setupRev1()
			c := w.stage(journalEdits)
			wantN, wantD, _ := w.candidateSeen(c)
			w.arm()
			go func() { _, _ = w.try(journalLast.method, journalLast.path, journalLast.body, cand(c)) }()
			w.waitHalted(point)
			w.kill()
			path := filepath.Join(w.dir, "root", "candidates", c+".jsonl")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			last := strings.LastIndexByte(string(data[:len(data)-1]), '\n') + 1
			if torn {
				// Part of the record, then what an unfinished write can leave: zeros.
				data = append(data[:last+(len(data)-last)/3], make([]byte, 64)...)
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			w.start("")
			w.waitUp()
			n, d, rows := w.candidateSeen(c)
			if torn && (n != wantN || d != wantD) {
				t.Errorf("a torn last record should leave the candidate as before it: %d %s, want %d %s", n, d, wantN, wantD)
			}
			if !torn && n != wantN+1 {
				t.Errorf("the untorn record should be kept: %d changes, want %d", n, wantN+1)
			}
			for _, e := range w.auditEvents() {
				if e["event"] == "candidate.unreadable" {
					t.Errorf("a torn last record is not damage: %v", e)
				}
			}
			if !strings.Contains(rows, "2001:db8:2::/48") || !strings.Contains(rows, "198.51.100.128/25") {
				t.Errorf("an earlier edit is missing from the diff: %s", rows)
			}
			// One more edit, kept across another restart.
			if r := w.call("PATCH", "/rest/test/link/wan0", map[string]any{"alias": "after-tear"}, cand(c)); r.status >= 300 {
				t.Fatalf("%d %s", r.status, r.body)
			}
			n2, d2, _ := w.candidateSeen(c)
			w.kill()
			w.start("")
			w.waitUp()
			if n3, d3, _ := w.candidateSeen(c); n3 != n2 || d3 != d2 {
				t.Errorf("the edit after the tear was lost: %d %s, want %d %s", n3, d3, n2, d2)
			}
			w.settled()
			w.committedWith(c, !torn)
			w.expectKernelAttr("link/wan0", "alias", "after-tear")
		})
	}
}