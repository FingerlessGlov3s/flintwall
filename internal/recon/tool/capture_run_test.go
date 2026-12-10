package tool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/recon"
)

// The audit entry for the start is written before tcpdump runs; a failing audit means no capture at all.
func TestCaptureStartIsAuditedBeforeTcpdumpRuns(t *testing.T) {
	s, _, al, _ := captureBox(t, "count")
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv("FW_FAKE_STARTED", started)
	runningAtAudit := true
	al.onEntry = func(ev string) {
		if ev == "tool.capture.start" {
			_, err := os.Stat(started)
			runningAtAudit = err == nil
		}
	}
	ctx := asUser(context.Background(), "alice", al)
	out, err := runCapture(s, ctx, map[string]any{"interface": "any", "count": 3.0, "file-name": "one", "filter": "port 53"})
	if err != nil {
		t.Fatal(err)
	}
	if runningAtAudit {
		t.Error("tcpdump was already running when the start was audited")
	}
	if _, err := os.Stat(started); err != nil {
		t.Error("tcpdump never ran, so the check above proves nothing")
	}
	starts := al.events("tool.capture.start")
	if len(starts) != 1 || !strings.Contains(starts[0], "tcpdump -i any") || !strings.Contains(starts[0], "(port 53)") || !strings.Contains(starts[0], "one") {
		t.Errorf("start entry: %v", starts)
	}
	if out["packets"] != 3 || out["stopped-by"] != "count" || out["file-name"] != "one" {
		t.Errorf("result: %v", out)
	}
	if stops := al.events("tool.capture.stop"); len(stops) != 1 || !strings.Contains(stops[0], "count") || !strings.Contains(stops[0], "alice") {
		t.Errorf("stop entry: %v", stops)
	}

	// The control: with the audit log failing, the same call runs nothing and leaves nothing.
	s2, dir2, al2, _ := captureBox(t, "count")
	al2.fail = true
	if _, err := runCapture(s2, asUser(context.Background(), "alice", al2), map[string]any{"interface": "any", "file-name": "two"}); err == nil || !strings.Contains(err.Error(), "audit") {
		t.Errorf("a failing audit log didn't stop the capture: %v", err)
	}
	if ents, _ := os.ReadDir(dir2); len(ents) != 0 {
		t.Errorf("files were left: %v", ents)
	}
}

// Packet text reaches the watcher and the pcap and nothing else (A-1535): not the status, the log, the
// audit, the result, the sidecar or the list. The pcap and the watcher have it, so the test can fail.
func TestPacketTextOnlyReachesTheCallerAndThePcap(t *testing.T) {
	s, dir, al, lb := captureBox(t, "count")
	ctx, seen := watching(asUser(context.Background(), "alice", al))
	out, err := runCapture(s, ctx, map[string]any{"interface": "any", "count": 4.0, "file-name": "marked"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(seen(), "\n"); !strings.Contains(got, marker) {
		t.Fatalf("the watcher didn't see the packets: %q", got)
	}
	if !bytes.Contains(mustRead(t, filepath.Join(dir, "marked.pcap")), []byte(marker)) {
		t.Fatal("the pcap doesn't have the marker, so the absence checks below prove nothing")
	}
	status := s.statusOf("/tool/capture")
	places := map[string]string{
		"result":  fmt.Sprint(out),
		"status":  fmt.Sprint(status),
		"audit":   al.all(),
		"log":     lb.String(),
		"list":    fmt.Sprint(mustList(t, s)),
		"sidecar": string(mustRead(t, filepath.Join(dir, "marked.json"))),
		"last":    fmt.Sprint(s.last["/tool/capture"]),
	}
	for name, text := range places {
		if strings.Contains(text, marker) {
			t.Errorf("packet text is in the %s: %.200s", name, text)
		}
	}
	if _, ok := out["lines"]; ok {
		t.Error("the result has lines")
	}
	if _, ok := status["lines"]; ok {
		t.Error("the status has lines")
	}
	if s.last["/tool/capture"]["packets"] != 4 {
		t.Errorf("remembered: %v", s.last["/tool/capture"])
	}
}

func TestCaptureRefusals(t *testing.T) {
	good := func() map[string]any { return map[string]any{"interface": "any", "count": 1.0} }
	run := func(edit func(a map[string]any), tweak func(s *Subsystem), watched bool) (map[string]any, error, string) {
		s, dir, al, _ := captureBox(t, "count")
		if tweak != nil {
			tweak(s)
		}
		a := good()
		if edit != nil {
			edit(a)
		}
		ctx := asUser(context.Background(), "alice", al)
		if watched {
			ctx, _ = watching(ctx)
		}
		out, err := runCapture(s, ctx, a)
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		return out, err, strings.Join(names, ",") + "|" + al.all()
	}
	if out, err, _ := run(nil, nil, false); err != nil || out["packets"] != 1 {
		t.Fatalf("control: %v %v", err, out)
	}
	for _, c := range []struct {
		name, code string
		edit       func(map[string]any)
		tweak      func(*Subsystem)
	}{
		{"a filter tcpdump refuses", "E-CAPTURE-1", func(a map[string]any) { a["filter"] = "BADFILTER ((" }, nil},
		{"no such interface", "E-CAPTURE-2", func(a map[string]any) { a["interface"] = "nosuch99" }, nil},
		{"unwatched with save=no", "E-CAPTURE-3", func(a map[string]any) { a["save"] = false }, nil},
		{"a name with a separator", "E-CAPTURE-4", func(a map[string]any) { a["file-name"] = "../x" }, nil},
		{"a leading dot", "E-CAPTURE-4", func(a map[string]any) { a["file-name"] = ".hidden" }, nil},
		{"a name too long", "E-CAPTURE-4", func(a map[string]any) { a["file-name"] = strings.Repeat("a", 65) }, nil},
		{"over the free space", "E-CAPTURE-5", func(a map[string]any) { a["size-limit"] = "600M" }, nil},
		{"free space unreadable", "E-CAPTURE-5", nil, func(s *Subsystem) { s.o.Free = func(string) (int64, error) { return 0, fmt.Errorf("no statfs") } }},
		{"no capture dataset", "E-CAPTURE-7", nil, func(s *Subsystem) { s.o.CaptureDir = "" }},
		{"the dataset isn't mounted", "E-CAPTURE-7", nil, func(s *Subsystem) { s.o.CaptureDir = filepath.Join(s.o.CaptureDir, "absent") }},
		{"no capture user", "E-CAPTURE-7", nil, func(s *Subsystem) { s.o.RunAsSelf, s.o.CaptureUser = false, "" }},
		{"tcpdump missing", "E-CAPTURE-7", nil, func(s *Subsystem) { s.o.Tcpdump = "/nonexistent/tcpdump" }},
		{"a bad helper", "port", func(a map[string]any) { a["port"] = []any{"70000"} }, nil},
	} {
		_, err, left := run(c.edit, c.tweak, false)
		if err == nil || !strings.Contains(err.Error(), c.code) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if strings.Contains(left, ".pcap") || strings.Contains(left, ".json") || strings.Contains(left, "tool.capture.start") {
			t.Errorf("%s: something was left or started: %s", c.name, left)
		}
	}
	// save=no watched is the near miss of E-CAPTURE-3: it runs, and saves nothing.
	out, err, left := run(func(a map[string]any) { a["save"] = false }, nil, true)
	if err != nil || strings.Contains(left, ".pcap") || out["file-name"] != nil {
		t.Errorf("save=no watched: %v %v %s", err, out, left)
	}
	// A taken name, with a first run as its control.
	s, _, al, _ := captureBox(t, "count")
	ctx := asUser(context.Background(), "alice", al)
	if _, err := runCapture(s, ctx, map[string]any{"interface": "any", "count": 1.0, "file-name": "same"}); err != nil {
		t.Fatal(err)
	}
	if _, err := runCapture(s, ctx, map[string]any{"interface": "any", "count": 1.0, "file-name": "same.pcap"}); err == nil || !strings.Contains(err.Error(), "E-CAPTURE-4") {
		t.Errorf("a taken name: %v", err)
	}
}

func TestCaptureStoppedBy(t *testing.T) {
	cases := []struct {
		mode, want string
		args       map[string]any
		act        func(s *Subsystem, cancel context.CancelCauseFunc, dir string)
	}{
		{"count", "count", map[string]any{"count": 3.0}, nil},
		{"full", "size", map[string]any{"size-limit": "1M", "duration": "4s"}, nil},
		{"forever", "duration", map[string]any{"duration": "1s"}, nil},
		{"forever", "stop", nil, func(s *Subsystem, cancel context.CancelCauseFunc, dir string) {
			waitStarted(dir)
			time.Sleep(200 * time.Millisecond)
			s.stopRuns("/tool/capture", "alice")
		}},
		{"forever", "caller-gone", nil, func(s *Subsystem, cancel context.CancelCauseFunc, dir string) {
			waitStarted(dir)
			time.Sleep(200 * time.Millisecond)
			cancel(fmt.Errorf("the caller went"))
		}},
		{"diskfull", "quota", nil, nil},
		{"crash", "error", nil, nil},
	}
	for _, c := range cases {
		s, dir, al, _ := captureBox(t, c.mode)
		base, cancel := context.WithCancelCause(context.Background())
		ctx := asUser(base, "alice", al)
		a := map[string]any{"interface": "any", "file-name": "r"}
		for k, v := range c.args {
			a[k] = v
		}
		if c.act != nil {
			go c.act(s, cancel, dir)
		}
		out, err := runCapture(s, ctx, a)
		cancel(nil)
		if err != nil {
			t.Errorf("%s: %v", c.want, err)
			continue
		}
		if out["stopped-by"] != c.want {
			t.Errorf("%s: stopped-by %v", c.want, out["stopped-by"])
		}
		if sc := mustRead(t, filepath.Join(dir, "r.json")); !strings.Contains(string(sc), `"stopped-by":"`+c.want+`"`) {
			t.Errorf("%s: sidecar %s", c.want, sc)
		}
		if c.want == "error" && !strings.Contains(fmt.Sprint(out["error"]), "permission") {
			t.Errorf("error: %v", out["error"])
		}
	}
	s, _, _, _ := captureBox(t, "count")
	if n, _ := s.stopRuns("/tool/capture", "alice"); n != 0 {
		t.Errorf("stopped %d with nothing running", n)
	}
}

// One run a user and two in all; the cap lifts when a run ends.
func TestCaptureCaps(t *testing.T) {
	s, _, al, _ := captureBox(t, "forever")
	var wg sync.WaitGroup
	start := func(user, name string, want int) context.CancelFunc {
		ctx, cancel := context.WithCancel(asUser(context.Background(), user, al))
		wg.Add(1)
		go func() {
			defer wg.Done()
			runCapture(s, ctx, map[string]any{"interface": "any", "file-name": name})
		}()
		waitRuns(s, want)
		return cancel
	}
	cancelA := start("alice", "a", 1)
	short := func(user, name string) (map[string]any, error) {
		// A refused run returns at once; one that was let in would go on, so it gets two seconds.
		ctx, cancel := context.WithTimeout(asUser(context.Background(), user, al), 2*time.Second)
		defer cancel()
		return runCapture(s, ctx, map[string]any{"interface": "any", "file-name": name})
	}
	_, err := short("alice", "a2")
	if err == nil || !strings.Contains(err.Error(), "E-CAPTURE-6") {
		t.Errorf("a second run for one user: %v", err)
	}
	cancelB := start("bob", "b", 2)
	_, err = short("carol", "c")
	if err == nil || !strings.Contains(err.Error(), "E-CAPTURE-6") || !strings.Contains(err.Error(), "2 runs") {
		t.Errorf("the total: %v", err)
	}
	st := s.statusOf("/tool/capture")
	if runs, _ := st["runs"].([]string); len(runs) != 2 || !strings.Contains(strings.Join(runs, ";"), "alice on any") {
		t.Errorf("runs in the status: %v", st["runs"])
	}
	// The control: when alice's run ends, carol can start.
	cancelA()
	waitRuns(s, 1)
	cancelC := start("carol", "c", 2)
	cancelB()
	cancelC()
	wg.Wait()
	if st := s.statusOf("/tool/capture"); st["running"] != 0 {
		t.Errorf("runs left: %v", st)
	}
}

// Stopping another user's run is allowed, and its end names both.
func TestCaptureStopByAnotherUserNamesBoth(t *testing.T) {
	s, _, al, _ := captureBox(t, "forever")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		runCapture(s, asUser(context.Background(), "alice", al), map[string]any{"interface": "any", "file-name": "x"})
	}()
	waitRuns(s, 1)
	time.Sleep(200 * time.Millisecond)
	var out map[string]any
	var err error
	for i := 0; i < 50; i++ {
		if out, err = s.Action(asUser(context.Background(), "bob", al), "/tool/capture", "stop", nil, "", nil); err != nil || out["stopped"] == 1 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if err != nil || out["stopped"] != 1 {
		t.Fatalf("%v %v", err, out)
	}
	if of, _ := out["of"].([]string); len(of) != 1 || of[0] != "alice" {
		t.Errorf("owners: %v", out["of"])
	}
	wg.Wait()
	stops := al.events("tool.capture.stop")
	if len(stops) != 1 || !strings.Contains(stops[0], "run of alice") || !strings.Contains(stops[0], "stopped by bob") {
		t.Errorf("both users should be named: %v", stops)
	}
	// The control: the owner stopping their own run names no one else.
	s2, _, al2, _ := captureBox(t, "forever")
	wg.Add(1)
	go func() {
		defer wg.Done()
		runCapture(s2, asUser(context.Background(), "alice", al2), map[string]any{"interface": "any", "file-name": "y"})
	}()
	waitRuns(s2, 1)
	time.Sleep(200 * time.Millisecond)
	s2.Action(asUser(context.Background(), "alice", al2), "/tool/capture", "stop", nil, "", nil)
	wg.Wait()
	if stops := al2.events("tool.capture.stop"); len(stops) != 1 || strings.Contains(stops[0], "stopped by") {
		t.Errorf("the owner's own stop: %v", stops)
	}
}

// A caller too slow to read gets lines skipped and told how many; the capture itself is whole.
func TestCaptureSlowCallerSkipsLinesNotPackets(t *testing.T) {
	s, dir, al, _ := captureBox(t, "flood")
	var mu sync.Mutex
	var lines, told int
	gate := make(chan struct{})
	ctx := recon.WithStream(asUser(context.Background(), "alice", al), func(l map[string]any) {
		<-gate
		mu.Lock()
		defer mu.Unlock()
		lines++
		if text, _ := l["text"].(string); strings.HasPrefix(text, "skipped ") {
			told++
		}
	})
	go func() { time.Sleep(500 * time.Millisecond); close(gate) }()
	out, err := runCapture(s, ctx, map[string]any{"interface": "any", "file-name": "slow"})
	if err != nil {
		t.Fatal(err)
	}
	if n := out["lines-skipped"].(int); n <= 0 {
		t.Fatalf("a caller that waited half a second for 20000 lines skipped none: %v", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if told == 0 {
		t.Error("the stream was not told that lines were skipped")
	}
	if lines > maxQueue+told+5 {
		t.Errorf("%d lines delivered from a queue of %d", lines, maxQueue)
	}
	if !bytes.Contains(mustRead(t, filepath.Join(dir, "slow.pcap")), []byte(marker)) {
		t.Error("the pcap is not whole")
	}
	// The control: a caller that keeps up skips nothing.
	s2, _, al2, _ := captureBox(t, "count")
	c2, _ := watching(asUser(context.Background(), "alice", al2))
	out, err = runCapture(s2, c2, map[string]any{"interface": "any", "count": 3.0})
	if err != nil || out["lines-skipped"] != 0 {
		t.Errorf("%v %v", err, out)
	}
}

// Text from the network is escaped before the caller sees it.
func TestCaptureLinesAreEscaped(t *testing.T) {
	var got []string
	var mu sync.Mutex
	q := newQueue(recon.WithStream(context.Background(), func(l map[string]any) { mu.Lock(); got = append(got, l["text"].(string)); mu.Unlock() }))
	q.Write([]byte("host \x1b]0;owned\x07 evil\nplain line\n"))
	q.close()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || strings.ContainsAny(got[0], "\x1b\x07") || !strings.Contains(got[0], `\x1b`) || got[1] != "plain line" {
		t.Errorf("%q", got)
	}
}

// --- saved captures -------------------------------------------------------------------------------

func TestCaptureListDownloadDelete(t *testing.T) {
	s, dir, al, _ := captureBox(t, "count")
	if _, err := runCapture(s, asUser(context.Background(), "alice", al), map[string]any{"interface": "any", "count": 3.0, "file-name": "cap1"}); err != nil {
		t.Fatal(err)
	}
	bob := asUser(context.Background(), "bob", al)
	l, err := s.Action(bob, "/tool/capture", "list", nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	caps := l["captures"].([]map[string]any)
	if len(caps) != 1 || caps[0]["name"] != "cap1" || caps[0]["user"] != "alice" || caps[0]["packets"] != 3 || caps[0]["size"].(int64) <= 0 {
		t.Errorf("list: %v", caps)
	}
	want := mustRead(t, filepath.Join(dir, "cap1.pcap"))
	sum := sha256.Sum256(want)
	d, err := s.Action(bob, "/tool/capture", "download", nil, "", map[string]any{"name": "cap1"})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := d["file"].(*recon.File)
	if !ok || f.Size != int64(len(want)) || f.SHA256 != hex.EncodeToString(sum[:]) || f.Name != "cap1.pcap" {
		t.Fatalf("download: %v", d)
	}
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(raw, want) {
		t.Error("the file is not the capture")
	}
	if _, err := s.Action(bob, "/tool/capture", "download", nil, "", map[string]any{"name": "cap1.pcap"}); err != nil {
		t.Fatal(err)
	}
	// Each download is audited.
	if got := al.events("tool.capture.download"); len(got) != 2 || !strings.Contains(got[0], "made by alice") {
		t.Errorf("download entries: %v", got)
	}
	for _, a := range []map[string]any{{"name": "../etc/passwd"}, {"name": "absent"}} {
		if _, err := s.Action(bob, "/tool/capture", "download", nil, "", a); err == nil {
			t.Errorf("%v was accepted", a)
		}
	}
	// Delete is audited first, and with a failing audit nothing is deleted.
	al.fail = true
	if _, err := s.Action(bob, "/tool/capture", "delete", nil, "", map[string]any{"name": "cap1"}); err == nil {
		t.Error("deleted with a failing audit log")
	}
	if _, err := os.Stat(filepath.Join(dir, "cap1.pcap")); err != nil {
		t.Error("the capture went with the audit failing")
	}
	al.fail = false
	if _, err := s.Action(bob, "/tool/capture", "delete", nil, "", map[string]any{"name": "cap1"}); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("left: %v", ents)
	}
	if got := al.events("tool.capture.delete"); len(got) != 1 || !strings.Contains(got[0], "made by alice") {
		t.Errorf("delete entry: %v", got)
	}
	runCapture(s, asUser(context.Background(), "alice", al), map[string]any{"interface": "any", "count": 1.0, "file-name": "cap2"})
	al.fail = true
	if d, err := s.Action(bob, "/tool/capture", "download", nil, "", map[string]any{"name": "cap2"}); err == nil || d != nil {
		t.Errorf("downloaded with a failing audit log: %v", d)
	}
}

// A sidecar the capture user could have rewritten is data: shown escaped, its name taken from the file's
// own name, and a symbolic link in its place not followed.
func TestCaptureListIsHostileSafe(t *testing.T) {
	s, dir, _, _ := captureBox(t, "count")
	os.WriteFile(filepath.Join(dir, "evil.json"), []byte(`{"name":"../../etc/passwd","user":"a\u001b[2Jb","interface":"x","command":"\u009b31m","start":"2026-11-15T00:00:00Z"}`), 0o600)
	os.WriteFile(filepath.Join(dir, "evil.pcap"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "junk.json"), []byte("not json"), 0o600)
	os.WriteFile(filepath.Join(dir, "huge.json"), bytes.Repeat([]byte("a"), 1<<20), 0o600)
	l := mustList(t, s)
	if len(l) != 1 || l[0]["name"] != "evil" {
		t.Fatalf("%v", l)
	}
	if text := fmt.Sprint(l); strings.ContainsAny(text, "\x1b\u009b") {
		t.Errorf("unescaped: %q", text)
	}
	if runtime.GOOS != "windows" {
		os.Remove(filepath.Join(dir, "evil.json"))
		secret := filepath.Join(t.TempDir(), "secret")
		os.WriteFile(secret, []byte(`{"user":"leak"}`), 0o600)
		if err := os.Symlink(secret, filepath.Join(dir, "link.json")); err != nil {
			t.Skip("no symbolic links here")
		}
		if l := mustList(t, s); len(l) != 0 {
			t.Errorf("a symbolic link was followed: %v", l)
		}
	}
}

func TestSweepDeletesExpiredCapturesAndAuditsThem(t *testing.T) {
	s, dir, _, _ := captureBox(t, "count")
	al := &auditLog{}
	s.o.Audit = al.write
	write := func(name string, end time.Time) {
		c := sidecar{Name: name, User: "alice", Interface: "any", Command: "tcpdump", Start: end.Add(-time.Minute), End: end, StoppedBy: "count"}
		if err := s.writeSidecar(c); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, name+".pcap"), []byte("p"), 0o600)
	}
	now := time.Now()
	write("old", now.Add(-25*time.Hour))
	write("fresh", now.Add(-23*time.Hour))
	s.sweepCaptures(now)
	for _, f := range []string{"old.pcap", "old.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("the expired capture's %s is still there", f)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "fresh.pcap")); err != nil {
		t.Error("the control, a capture of 23 hours, went")
	}
	if got := al.events("tool.capture.delete"); len(got) != 1 || !strings.Contains(got[0], "old") || !strings.Contains(got[0], "expired") {
		t.Errorf("%v", got)
	}
	al.fail = true
	s.sweepCaptures(now.Add(48 * time.Hour))
	if _, err := os.Stat(filepath.Join(dir, "fresh.pcap")); err != nil {
		t.Error("deleted without being able to audit")
	}
}

// A run in progress leaves a record that says the core went away, until it ends.
func TestRunStartsWithCoreRestartSidecar(t *testing.T) {
	s, dir, al, _ := captureBox(t, "forever")
	ctx, cancel := context.WithCancel(asUser(context.Background(), "alice", al))
	done := make(chan struct{})
	go func() { runCapture(s, ctx, map[string]any{"interface": "any", "file-name": "live"}); close(done) }()
	waitRuns(s, 1)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(filepath.Join(dir, "live.json")); err == nil && strings.Contains(string(b), `"core-restart"`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "live.json")); !strings.Contains(string(b), `"stopped-by":"core-restart"`) {
		t.Errorf("a run in progress has no restart note: %s", b)
	}
	cancel()
	<-done
	if b, _ := os.ReadFile(filepath.Join(dir, "live.json")); strings.Contains(string(b), "core-restart") {
		t.Errorf("a finished run still says core-restart: %s", b)
	}
}

// A tool's remembered status keeps no line of output: a run that does return lines (ping's) has them
// stripped, and the capture returns none to begin with. This is the guard behind both.
func TestRememberKeepsNoLines(t *testing.T) {
	s, _, _, _ := captureBox(t, "count")
	s.remember("/tool/capture", map[string]any{"command": "tcpdump", "packets": 3,
		"lines": []map[string]any{{"text": marker}}, "table": map[string]any{"x": marker}})
	last := s.last["/tool/capture"]
	if strings.Contains(fmt.Sprint(last), marker) || last["packets"] != 3 {
		t.Errorf("remembered %v", last)
	}
	// Ping's own last line still shows its fields, which is what remember is for: the control.
	s.remember("/tool/ping", map[string]any{"sent": 4, "lines": []map[string]any{{"seq": 4, "host": "192.0.2.1"}}})
	if got := s.last["/tool/ping"]; got["host"] != "192.0.2.1" || got["sent"] != 4 {
		t.Errorf("ping: %v", got)
	}
}

// waitStarted waits until tcpdump is running: the stand-in writes the pcap as it starts.
func waitStarted(dir string) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "r.pcap")); err == nil {
			time.Sleep(100 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// tcpdump 4.99 does not report a write that failed for want of space: it goes on counting packets while
// the file stops growing. The core reads the dataset's free space itself, so the run ends as quota with
// nothing on stderr to say so. The control is the same run with the space there, which ends at its duration.
func TestCaptureQuotaWithoutAnyErrorFromTcpdump(t *testing.T) {
	for _, full := range []bool{false, true} {
		s, dir, al, _ := captureBox(t, "forever")
		var low atomic.Bool
		s.o.Free = func(string) (int64, error) {
			if low.Load() {
				return 4096, nil
			}
			return 500 << 20, nil
		}
		base, cancel := context.WithCancelCause(context.Background())
		ctx := asUser(base, "alice", al)
		if full {
			go func() {
				waitStarted(dir)
				time.Sleep(200 * time.Millisecond)
				low.Store(true)
			}()
		}
		out, err := runCapture(s, ctx, map[string]any{"interface": "any", "file-name": "r", "duration": "2s"})
		cancel(nil)
		if err != nil {
			t.Fatal(err)
		}
		want := map[bool]string{false: "duration", true: "quota"}[full]
		if out["stopped-by"] != want {
			t.Errorf("full=%v: stopped-by %v, want %s", full, out["stopped-by"], want)
		}
	}
}

// A-4082: saved captures are cut by the wall clock, so the cut asks the clock guard like every
// other. A clock stepped forward by a day holds it; a capture that is running is never expired, and a pcap with no
// record beside it goes when it is that old (the comment always said so). Controls: the same sweep with a guard
// that saw no step removes the old ones and the orphan and keeps the running one and the fresh one.
func TestSweepAsksTheClockGuardAndSparesARunningCapture(t *testing.T) {
	s, dir, al, _ := captureBox(t, "forever")
	logAudit := &auditLog{}
	s.o.Audit = logAudit.write
	ctx, cancel := context.WithCancel(asUser(context.Background(), "alice", al))
	done := make(chan struct{})
	go func() { runCapture(s, ctx, map[string]any{"interface": "any", "file-name": "live"}); close(done) }()
	waitRuns(s, 1)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(filepath.Join(dir, "live.json")); err == nil && strings.Contains(string(b), `"core-restart"`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer func() { cancel(); <-done }()
	now := time.Now()
	write := func(name string, end time.Time) {
		c := sidecar{Name: name, User: "alice", Interface: "any", Command: "tcpdump", Start: end.Add(-time.Minute), End: end, StoppedBy: "count"}
		if err := s.writeSidecar(c); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, name+".pcap"), []byte("p"), 0o600)
	}
	for _, n := range []string{"old1", "old2", "old3"} {
		write(n, now.Add(-25*time.Hour))
	}
	write("fresh", now.Add(-2*time.Hour))
	orphan := filepath.Join(dir, "orphan.pcap")
	os.WriteFile(orphan, []byte("p"), 0o600)
	os.Chtimes(orphan, now.Add(-30*time.Hour), now.Add(-30*time.Hour))
	exists := func(n string) bool { _, err := os.Stat(filepath.Join(dir, n)); return err == nil }
	ok := func(g *clockguard.Guard) {
		s.o.Guard = g
	}
	// A guard that saw the clock step two days forward: nothing goes, and it says so.
	el := time.Duration(0)
	wall := now
	g := clockguard.New(func() time.Time { return wall }, func() time.Duration { return el })
	g.Check()
	wall = wall.Add(48 * time.Hour)
	ok(g)
	s.sweepCaptures(wall)
	for _, n := range []string{"old1.pcap", "old2.json", "old3.pcap", "orphan.pcap", "fresh.pcap", "live.json"} {
		if !exists(n) {
			t.Errorf("a clock step deleted %s", n)
		}
	}
	if r := strings.Join(g.Reasons(), ";"); !strings.Contains(r, "saved captures") {
		t.Errorf("the hold is not said for the captures: %q", r)
	}
	if got := logAudit.events("tool.capture.delete"); len(got) != 0 {
		t.Errorf("deleted and audited under a hold: %v", got)
	}
	// Control: a guard that saw no step.
	ok(clockguard.New(time.Now, func() time.Duration { return 0 }))
	s.sweepCaptures(now.Add(10 * time.Minute))
	for _, n := range []string{"old1.pcap", "old1.json", "old2.pcap", "old3.json", "orphan.pcap"} {
		if exists(n) {
			t.Errorf("control: %s is still there", n)
		}
	}
	for _, n := range []string{"fresh.pcap", "fresh.json", "live.json"} {
		if !exists(n) {
			t.Errorf("control: %s went", n)
		}
	}
	// The running capture is spared even when its start is a long way back by the clock the sweep uses.
	s.sweepCaptures(now.Add(72 * time.Hour))
	if !exists("live.json") {
		t.Error("a capture that is running was expired")
	}
	if got := logAudit.events("tool.capture.delete"); len(got) != 5 {
		t.Errorf("audited %d deletions, want the 3 old captures, the orphan and the fresh one that aged at +72h: %v", len(got), got)
	}
}
