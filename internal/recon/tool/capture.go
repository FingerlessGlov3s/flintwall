package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	tschema "flintwall.org/flintwall/internal/schema/tool"
	"flintwall.org/flintwall/internal/termsafe"
)

// The packet capture (A-1536). One tcpdump per run, as the capture user with CAP_NET_RAW alone. Its
// text goes to the caller and nowhere else: never to the status, the log or the audit. The pcap goes
// to the capture dataset (A-1571), with a sidecar describing it.

const (
	// CaptureKeep is how long a saved capture is kept (A-1572).
	CaptureKeep = 24 * time.Hour
	// maxQueue is how many lines wait for a slow caller before lines are skipped.
	maxQueue = 1000
	// chunk is the size of a download piece when streamed, and maxPiece when not.
	chunk    = 64 << 10
	maxPiece = 4 << 20
	// onlyHeaders keeps both families' headers: 14 + 4 + 40 + extension headers + 60 for TCP is past 96.
	onlyHeaders = 192
)

// captureSpec is a capture, ready to become an argv.
type captureSpec struct {
	Iface      string
	Dir        string // any, rx or tx
	Snap       int
	NoPromisc  bool
	BufKiB     int
	Verbosity  int
	LinkHeader bool
	Payload    string
	Timestamp  string
	UseDNS     bool
	Quiet      bool
	Count      int
	File       string // the pcap's path, or "" for no saving
	Filter     string
}

// captureArgv is tcpdump's argv. The filter is the last element, after "--", so it can't be read as an
// option whatever it says.
func captureArgv(sp captureSpec) []string {
	a := []string{"-i", sp.Iface, "-Q", map[string]string{"rx": "in", "tx": "out"}[sp.Dir]}
	if sp.Dir == "" || sp.Dir == "any" {
		a[3] = "inout"
	}
	a = append(a, "-s", strconv.Itoa(sp.Snap))
	if sp.NoPromisc {
		a = append(a, "-p")
	}
	if sp.BufKiB > 0 {
		a = append(a, "-B", strconv.Itoa(sp.BufKiB))
	}
	a = append(a, "-U", "-l", "--immediate-mode")
	if !sp.UseDNS {
		a = append(a, "-nn")
	}
	if sp.Verbosity > 0 {
		a = append(a, "-"+strings.Repeat("v", sp.Verbosity))
	}
	if sp.LinkHeader {
		a = append(a, "-e")
	}
	switch sp.Payload {
	case "hex":
		a = append(a, "-X")
	case "hex-with-link":
		a = append(a, "-XX")
	case "ascii":
		a = append(a, "-A")
	}
	switch sp.Timestamp {
	case "absolute":
		a = append(a, "-tttt")
	case "delta":
		a = append(a, "-ttt")
	case "since-start":
		a = append(a, "-ttttt")
	case "none":
		a = append(a, "-t")
	}
	if sp.Quiet {
		a = append(a, "-q")
	}
	if sp.Count > 0 {
		a = append(a, "-c", strconv.Itoa(sp.Count))
	}
	if sp.File != "" {
		a = append(a, "-w", sp.File, "--print")
	}
	a = append(a, "--")
	if sp.Filter != "" {
		a = append(a, sp.Filter)
	}
	return a
}

// ownSession is the filter term that leaves out the session asking: the caller's address and the
// service port it came in on.
func ownSession(source, local string) string {
	src, err := netip.ParseAddr(strings.TrimSpace(source))
	if err != nil {
		if ap, aerr := netip.ParseAddrPort(source); aerr == nil {
			src = ap.Addr()
		} else {
			return ""
		}
	}
	_, port, err := net.SplitHostPort(local)
	if err != nil {
		return ""
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return ""
	}
	return fmt.Sprintf("not (host %s and tcp port %s)", src.Unmap(), port)
}

var summaryRe = regexp.MustCompile(`(?m)^(\d+) packets? (captured|received by filter|dropped by kernel|dropped by interface)`)

// parseSummary reads tcpdump's exit summary.
func parseSummary(stderr string) map[string]int {
	out := map[string]int{}
	for _, m := range summaryRe.FindAllStringSubmatch(stderr, -1) {
		n, _ := strconv.Atoi(m[1])
		out[m[2]] = n
	}
	return out
}

// queue hands a caller its lines without letting a slow one stop tcpdump: a bounded queue, and a count
// of what was skipped, said in the stream as it happens (A-1536).
type queue struct {
	ctx     context.Context
	ch      chan string
	done    chan struct{}
	skipped atomic.Int64
	b       []byte
	mu      sync.Mutex
}

func newQueue(ctx context.Context) *queue {
	q := &queue{ctx: ctx, ch: make(chan string, maxQueue), done: make(chan struct{})}
	go func() {
		defer close(q.done)
		told := int64(0)
		for l := range q.ch {
			recon.Emit(ctx, map[string]any{"text": l})
			if n := q.skipped.Load(); n > told {
				recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("skipped %d lines", n-told)})
				told = n
			}
		}
		if n := q.skipped.Load(); n > told {
			recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("skipped %d lines", n-told)})
		}
	}()
	return q
}

func (q *queue) Write(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.b = append(q.b, p...)
	for {
		i := bytes.IndexByte(q.b, '\n')
		if i < 0 {
			break
		}
		l := string(q.b[:i])
		q.b = q.b[i+1:]
		select {
		case q.ch <- termsafe.Clean(l):
		default:
			q.skipped.Add(1)
		}
	}
	// A line longer than a packet can print is cut, not held without end.
	if len(q.b) > 1<<20 {
		q.b = q.b[:0]
		q.skipped.Add(1)
	}
	return len(p), nil
}

func (q *queue) close() int64 {
	q.mu.Lock()
	if len(q.b) > 0 {
		select {
		case q.ch <- termsafe.Clean(string(q.b)):
		default:
			q.skipped.Add(1)
		}
		q.b = nil
	}
	q.mu.Unlock()
	close(q.ch)
	<-q.done
	return q.skipped.Load()
}

// sidecar is what is kept beside a pcap. It holds no packet data: the interface, the command (whose
// filter holds addresses, which is why list needs capture) and the counts.
type sidecar struct {
	Name      string    `json:"name"`
	User      string    `json:"user"`
	Interface string    `json:"interface"`
	Command   string    `json:"command"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Packets   int       `json:"packets"`
	StoppedBy string    `json:"stopped-by"`
	StoppedAt string    `json:"stopped-note,omitempty"`
}

var (
	errSize     = errors.New("the capture reached its size limit")
	errDuration = errors.New("the capture reached its duration")
	errQuota    = errors.New("the capture dataset is full")
)

// quotaFloor is the free space at which a run stops as full. tcpdump 4.99 ignores a failed write when it
// flushes each packet (-U): it keeps counting packets while the file stops growing and says nothing, so
// the core watches the dataset's free space itself. Room is left for the record beside the capture.
const quotaFloor = 64 << 10

func (s *Subsystem) captureDir() string { return s.o.CaptureDir }

// freeBytes is the capture dataset's free space, which its quota limits.
func (s *Subsystem) freeBytes() (int64, error) {
	if s.o.Free != nil {
		return s.o.Free(s.captureDir())
	}
	return freeSpace(s.captureDir())
}

var nameOK = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)

// captureName is a saved capture's name from the argument, without ".pcap".
func captureName(in string) (string, bool) {
	n := strings.TrimSuffix(in, ".pcap")
	return n, nameOK.MatchString(n)
}

func tsName(iface string, t time.Time) string {
	return strings.NewReplacer(".", "_").Replace(iface) + "-" + t.UTC().Format("20060102T150405Z")
}

// capture runs a capture.
func (s *Subsystem) capture(ctx context.Context, e *schema.Effective, args map[string]any, m *runMeta) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	watched := recon.Streaming(ctx)
	iface := str(args, "interface")
	if iface != "any" {
		if _, err := net.InterfaceByName(iface); err != nil {
			return nil, recon.BadArg("interface", "E-CAPTURE-2", "E-CAPTURE-2: there is no interface %s", iface)
		}
	}
	s.mu.Lock()
	m.Iface = iface
	s.mu.Unlock()
	save := !has(args, "save") || flag(args, "save")
	if !save && !watched {
		return nil, recon.BadArg("save", "E-CAPTURE-3", "E-CAPTURE-3: a capture nobody watches has nowhere to go: set save=yes, or run it from a caller that watches, as the CLI does")
	}
	if s.o.CaptureUser == "" && !s.o.RunAsSelf {
		return nil, recon.Refused("E-CAPTURE-7", "E-CAPTURE-7: there is no capture user on this box, so a capture can't run with less than the core's rights")
	}
	cred, err := s.captureCred()
	if err != nil {
		return nil, err
	}
	bin, err := look(s.o.Tcpdump)
	if err != nil {
		return nil, recon.Unavailable("E-CAPTURE-7", "E-CAPTURE-7: %v", err)
	}
	dur := dur(args, "duration", tschema.CaptureDefaultDuration)
	if dur > tschema.CaptureMaxDuration || dur < time.Second {
		return nil, recon.BadArg("duration", "E-TOOL-3", "duration is 1 second to 1 hour")
	}
	limit := int64(tschema.CaptureDefaultSize)
	if has(args, "size-limit") {
		v, err := schema.Size(1<<20, tschema.CaptureQuota).Normalize(args["size-limit"])
		if err != nil {
			return nil, recon.BadArg("size-limit", "E-TOOL-3", "size-limit %v", err)
		}
		limit = v.Int()
	}
	var name, pcap string
	if save {
		if s.captureDir() == "" {
			return nil, recon.Refused("E-CAPTURE-7", "E-CAPTURE-7: there is no capture dataset on this box, so a capture can't be saved: set save=no to watch without saving")
		}
		if st, err := os.Stat(s.captureDir()); err != nil || !st.IsDir() {
			return nil, recon.Refused("E-CAPTURE-7", "E-CAPTURE-7: the capture dataset isn't mounted, so a capture can't be saved: set save=no to watch without saving")
		}
		free, err := s.freeBytes()
		if err != nil {
			return nil, fmt.Errorf("E-CAPTURE-5: the capture dataset's free space can't be read: %v", err)
		}
		if limit > free {
			return nil, recon.BadArg("size-limit", "E-CAPTURE-5", "E-CAPTURE-5: size-limit %d bytes is over the %d free on the capture dataset: lower it, or delete a capture", limit, free)
		}
		if has(args, "file-name") {
			var ok bool
			if name, ok = captureName(str(args, "file-name")); !ok {
				return nil, recon.BadArg("file-name", "E-CAPTURE-4", "E-CAPTURE-4: file-name is 1 to 64 letters, digits, dots, dashes and underscores, not starting with a dot, and has no path separator")
			}
		} else {
			name = tsName(iface, time.Now())
		}
		pcap = filepath.Join(s.captureDir(), name+".pcap")
		if _, err := os.Lstat(pcap); err == nil {
			return nil, recon.BadArg("file-name", "E-CAPTURE-4", "E-CAPTURE-4: a capture called %s is there already: pick another name, or delete it", name)
		}
	}
	// The filter: helpers and filter, then the caller's own session out.
	var cfg *schema.Config
	if e != nil {
		cfg = e.Config
	}
	filter, err := compileFilter(args, cfg)
	if err != nil {
		return nil, err
	}
	if !has(args, "exclude-own-session") || flag(args, "exclude-own-session") {
		if env != nil {
			if t := ownSession(env.Source, env.Local); t != "" {
				if filter != "" {
					filter += " and (" + t + ")"
				} else {
					filter = t
				}
			}
		}
	}
	sp := captureSpec{Iface: iface, Dir: str(args, "direction"), Snap: num(args, "max-packet-size", 262144), NoPromisc: has(args, "promiscuous") && !flag(args, "promiscuous"),
		BufKiB: num(args, "buffer-size", 0), Verbosity: num(args, "verbosity", 0), LinkHeader: flag(args, "link-header"), Payload: str(args, "payload"),
		Timestamp: str(args, "timestamp"), UseDNS: flag(args, "use-dns"), Quiet: flag(args, "quiet"), Count: num(args, "count", 0), File: pcap, Filter: filter}
	if flag(args, "only-headers") {
		sp.Snap = onlyHeaders
	}
	argv := captureArgv(sp)
	command := "tcpdump " + shell(argv)
	// The filter is compiled by tcpdump itself, as the capture user, before anything runs.
	dargv := []string{"-d", "-i", iface, "--"}
	if filter != "" {
		dargv = append(dargv, filter)
	}
	chk := exec.CommandContext(ctx, bin, dargv...)
	s.drop(chk, cred)
	var cerr bytes.Buffer
	chk.Stderr = &cerr
	if err := chk.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx) // stopped before it began: not the filter's fault
		}
		msg := TcpdumpRefusal(cerr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, recon.BadArg("filter", "E-CAPTURE-1", "E-CAPTURE-1: tcpdump refused the filter: %s", termsafe.Clean(msg))
	}
	// On record before it runs (A-1535). A log that can't be written means no capture.
	if env == nil || env.Audit == nil {
		return nil, errors.New("the audit log is not reachable, so the capture is not started")
	}
	startNote := fmt.Sprintf("interface %s, file %s, size-limit %d, duration %s, command %s", iface, orNone(name), limit, dur, command)
	if err := env.Audit("tool.capture.start", tschema.CapturePath, startNote); err != nil {
		return nil, fmt.Errorf("the audit log can't be written, so the capture is not started: %v", err)
	}
	started := time.Now()
	side := sidecar{Name: name, User: m.User, Interface: iface, Command: command, Start: started.UTC(), StoppedBy: "core-restart"}
	if save {
		if err := s.writeSidecar(side); err != nil {
			s.audit(env, "tool.capture.stop", fmt.Sprintf("did not start: %v", err))
			return nil, fmt.Errorf("the capture's record can't be written: %v", err)
		}
		s.mu.Lock()
		m.Bytes = func() int64 { return fileSize(pcap) }
		if s.saving == nil {
			s.saving = map[string]bool{}
		}
		s.saving[name] = true
		s.mu.Unlock()
		// While it runs it is not an old capture, whatever its start says, and the sweep leaves it alone.
		defer func() {
			s.mu.Lock()
			delete(s.saving, name)
			s.mu.Unlock()
		}()
	}

	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	cmd := exec.CommandContext(runCtx, bin, argv...)
	interrupt(cmd)
	s.drop(cmd, cred)
	var stderr limitedBuf
	cmd.Stderr = &stderr
	var q *queue
	if watched {
		q = newQueue(ctx)
		cmd.Stdout = q
	}
	runErr := cmd.Start()
	if runErr == nil {
		niceDown(cmd.Process.Pid)
		go func() {
			t := time.NewTimer(dur)
			defer t.Stop()
			tick := time.NewTicker(250 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-t.C:
					cancelRun(errDuration)
					return
				case <-tick.C:
					if pcap != "" && fileSize(pcap) >= limit {
						cancelRun(errSize)
						return
					}
					if pcap != "" {
						if free, err := s.freeBytes(); err == nil && free < quotaFloor {
							cancelRun(errQuota)
							return
						}
					}
				}
			}
		}()
		runErr = cmd.Wait()
	}
	var skipped int64
	if q != nil {
		skipped = q.close()
	}
	end := time.Now()
	sum := parseSummary(stderr.String())
	why := captureWhy(ctx, runCtx, runErr, stderr.String(), sp.Count, sum["captured"])
	out := map[string]any{"command": command, "packets": sum["captured"], "received-by-filter": sum["received by filter"],
		"dropped-by-kernel": sum["dropped by kernel"], "dropped-by-interface": sum["dropped by interface"], "stopped-by": why, "lines-skipped": int(skipped)}
	if save {
		out["file-name"] = name
		out["bytes-written"] = fileSize(pcap)
		side.End, side.Packets, side.StoppedBy = end.UTC(), sum["captured"], why
		_ = s.writeSidecar(side)
	}
	by := ""
	s.mu.Lock()
	stopper := m.Stopper
	s.mu.Unlock()
	if stopper != "" {
		by = ", stopped by " + stopper
	}
	s.audit(env, "tool.capture.stop", fmt.Sprintf("run of %s on %s%s: %s, %d packets, %d dropped by the kernel, %d bytes, file %s", m.User, iface, by, why, sum["captured"], sum["dropped by kernel"], out["bytes-written"], orNone(name)))
	if runErr != nil && why == "error" {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		out["error"] = termsafe.Clean(msg)
	}
	return out, nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func (s *Subsystem) audit(env *recon.ActionEnv, event, detail string) {
	if env != nil && env.Audit != nil {
		if err := env.Audit(event, tschema.CapturePath, detail); err != nil {
			s.o.Log.Error("the audit log can't be written", "event", event, "err", err)
		}
	}
}

// captureWhy says why a run ended.
func captureWhy(ctx, runCtx context.Context, runErr error, stderr string, count, captured int) string {
	switch cause := context.Cause(runCtx); {
	case errors.Is(cause, errSize):
		return "size"
	case errors.Is(cause, errQuota):
		return "quota"
	case errors.Is(cause, errDuration):
		return "duration"
	case ctx.Err() != nil && errors.Is(context.Cause(ctx), errStopped):
		return "stop"
	case ctx.Err() != nil:
		return "caller-gone"
	}
	if strings.Contains(stderr, "No space left on device") || strings.Contains(stderr, "Disk quota exceeded") {
		return "quota"
	}
	if runErr != nil {
		return "error"
	}
	if count > 0 && captured >= count {
		return "count"
	}
	return "ended"
}

// limitedBuf keeps the first 64 KiB of a program's stderr.
type limitedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := 64<<10 - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func fileSize(p string) int64 {
	if st, err := os.Lstat(p); err == nil {
		return st.Size()
	}
	return 0
}

// --- saved captures -------------------------------------------------------------------------------

func (s *Subsystem) sidecarPath(name string) string {
	return filepath.Join(s.captureDir(), name+".json")
}

func (s *Subsystem) writeSidecar(c sidecar) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFileNoFollow(s.sidecarPath(c.Name), b, s.owner())
}

// readSidecar reads one, and refuses anything that is not a plain file of the capture user's own.
func (s *Subsystem) readSidecar(name string) (sidecar, error) {
	b, err := readFileNoFollow(s.sidecarPath(name), 1<<16, s.owner())
	if err != nil {
		return sidecar{}, err
	}
	var c sidecar
	if err := json.Unmarshal(b, &c); err != nil {
		return sidecar{}, err
	}
	c.Name = name // the file's name, not what the file says
	return c, nil
}

// captureList is the saved captures, newest first.
func (s *Subsystem) captureList() ([]map[string]any, error) {
	if s.captureDir() == "" {
		return nil, recon.Refused("E-CAPTURE-7", "E-CAPTURE-7: there is no capture dataset on this box")
	}
	ents, err := os.ReadDir(s.captureDir())
	if err != nil {
		return nil, err
	}
	var rows []sidecar
	sizes := map[string]int64{}
	for _, en := range ents {
		n, ok := strings.CutSuffix(en.Name(), ".json")
		if !ok || !nameOK.MatchString(n) {
			continue
		}
		c, err := s.readSidecar(n)
		if err != nil {
			continue
		}
		sizes[n] = fileSize(filepath.Join(s.captureDir(), n+".pcap"))
		rows = append(rows, c)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Start.After(rows[j].Start) })
	var out []map[string]any
	for _, c := range rows {
		out = append(out, map[string]any{"name": termsafe.Clean(c.Name), "size": sizes[c.Name], "user": termsafe.Clean(c.User), "start": c.Start.Format(time.RFC3339),
			"end": captureEnd(c.End), "interface": termsafe.Clean(c.Interface), "command": termsafe.Clean(c.Command), "packets": c.Packets, "stopped-by": termsafe.Clean(c.StoppedBy)})
	}
	return out, nil
}

func captureEnd(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// captureAction is list, download and delete.
func (s *Subsystem) captureAction(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	switch name {
	case "list":
		l, err := s.captureList()
		if err != nil {
			return nil, err
		}
		return map[string]any{"captures": l}, nil
	case "download", "delete":
	default:
		return nil, recon.ErrNoAction
	}
	if s.captureDir() == "" {
		return nil, recon.Refused("E-CAPTURE-7", "E-CAPTURE-7: there is no capture dataset on this box")
	}
	n, ok := captureName(str(args, "name"))
	if !ok {
		return nil, recon.BadArg("name", "E-CAPTURE-4", "E-CAPTURE-4: that is not a capture's name")
	}
	c, err := s.readSidecar(n)
	if err != nil {
		return nil, recon.BadArg("name", "E-CAPTURE-8", "there is no capture called %s", n)
	}
	pcap := filepath.Join(s.captureDir(), n+".pcap")
	if name == "delete" {
		if env == nil || env.Audit == nil {
			return nil, errors.New("the audit log is not reachable, so nothing is deleted")
		}
		if err := env.Audit("tool.capture.delete", tschema.CapturePath, fmt.Sprintf("capture %s made by %s", n, c.User)); err != nil {
			return nil, fmt.Errorf("the audit log can't be written, so nothing is deleted: %v", err)
		}
		for _, p := range []string{pcap, s.sidecarPath(n)} {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		return map[string]any{"deleted": n}, nil
	}
	// download
	if env == nil || env.Audit == nil {
		return nil, errors.New("the audit log is not reachable, so nothing is downloaded")
	}
	f, size, err := openNoFollow(pcap, s.owner())
	if err != nil {
		return nil, fmt.Errorf("capture %s has no packets file: %v", n, err)
	}
	defer f.Close()
	if err := env.Audit("tool.capture.download", tschema.CapturePath, fmt.Sprintf("capture %s made by %s, %d bytes", n, c.User, size)); err != nil {
		return nil, fmt.Errorf("the audit log can't be written, so nothing is downloaded: %v", err)
	}
	sum, _ := sha256File(f)
	owner := s.owner()
	// The file is read again, as the download route writes it: the core never holds the capture.
	return map[string]any{"file": &recon.File{Name: n + ".pcap", Size: size, SHA256: sum, ContentType: "application/vnd.tcpdump.pcap",
		Open: func() (io.ReadCloser, error) {
			ff, _, err := openNoFollow(pcap, owner)
			return ff, err
		}}}, nil
}

// sweepCaptures deletes the captures older than CaptureKeep, and any pcap with no record beside it that old.
// Each deletion is audited as expired. A capture that is running is never one of them, whatever its start says,
// and the clock guard is asked first, as it is for every age cut: a clock stepped forward by a day or more
// would otherwise delete every saved capture at the next pass (A-4082).
func (s *Subsystem) sweepCaptures(now time.Time) {
	if s.captureDir() == "" {
		return
	}
	ents, err := os.ReadDir(s.captureDir())
	if err != nil {
		return
	}
	s.mu.Lock()
	live := maps.Clone(s.saving)
	s.mu.Unlock()
	type cut struct {
		name, user string
		orphan     bool
	}
	var due []cut
	total := 0
	hasRecord := map[string]bool{}
	for _, en := range ents {
		n, ok := strings.CutSuffix(en.Name(), ".json")
		if !ok || !nameOK.MatchString(n) {
			continue
		}
		hasRecord[n] = true
		if live[n] {
			continue
		}
		total++
		c, err := s.readSidecar(n)
		when := c.Start
		if err == nil && !c.End.IsZero() {
			when = c.End
		}
		if err != nil {
			if info, ierr := en.Info(); ierr == nil {
				when = info.ModTime()
			}
		}
		if now.Sub(when) >= CaptureKeep {
			due = append(due, cut{name: n, user: c.User})
		}
	}
	// A pcap with no record beside it is not listed, and still takes the dataset's room: it goes when its file
	// is that old.
	for _, en := range ents {
		n, ok := strings.CutSuffix(en.Name(), ".pcap")
		if !ok || !nameOK.MatchString(n) || hasRecord[n] || live[n] {
			continue
		}
		total++
		if info, ierr := en.Info(); ierr == nil && now.Sub(info.ModTime()) >= CaptureKeep {
			due = append(due, cut{name: n, orphan: true})
		}
	}
	g := s.o.Guard
	if g == nil {
		g = clockguard.Shared
	}
	if !g.AllowFrom("the saved captures", len(due), total, 1<<30) {
		return
	}
	for _, c := range due {
		if s.o.Audit != nil {
			what := fmt.Sprintf("capture %s made by %s: expired", c.name, c.user)
			if c.orphan {
				what = fmt.Sprintf("capture file %s with no record beside it: expired", c.name)
			}
			if err := s.o.Audit("tool.capture.delete", tschema.CapturePath, what); err != nil {
				s.o.Log.Error("an expired capture is not deleted, as the audit log can't be written", "capture", c.name, "err", err)
				continue
			}
		}
		_ = os.Remove(filepath.Join(s.captureDir(), c.name+".pcap"))
		_ = os.Remove(s.sidecarPath(c.name))
	}
}

// TcpdumpRefusal is what tcpdump -d said of a filter it refused, without its warnings: on any it warns twice that the
// device has no promiscuous mode, a "tcpdump: WARNING:" line and a parenthesised note, before the real error, which
// would otherwise come after them in the message (A-4350, A-4381). With only warnings, they are what it said.
func TcpdumpRefusal(stderr string) string {
	var keep []string
	all := strings.Split(strings.TrimSpace(stderr), "\n")
	for _, l := range all {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "tcpdump: WARNING:") || (strings.HasPrefix(t, "(") && strings.HasSuffix(t, ")")) {
			continue
		}
		keep = append(keep, l)
	}
	if len(keep) == 0 {
		keep = all
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}
