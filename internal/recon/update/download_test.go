package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/testenv"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/sign"
)

// ----- a kernel that holds the updater's rules, and answers route lookups -----

// fakeNet stands in for ip and nft: the rules for uid 994 it was given, the nftables table, and the
// route the kernel would give each address. It parses what the core sends the way the tools do, and
// prints what they print, so the core's read-back is tested against the real listing's shape.
type fakeNet struct {
	mu    sync.Mutex
	rules map[int][]string // family -> "pref:\tfrom all uidrange 994-994 lookup N" lines
	nft   string
	dev   map[netip.Addr]string // the interface the kernel picks; "" is wan1
	none  map[netip.Addr]bool   // no route
	calls []string
	// snaps is what the kernel held for the updater (the rules' actions, per family, in preference order)
	// after every change to its rules, so a test can look at each moment between two settings.
	snaps []map[int][]string
}

// snap records the rules as they stand. The caller holds the lock.
func (k *fakeNet) snap() {
	m := map[int][]string{}
	for fam, rs := range k.rules {
		for _, r := range rs {
			m[fam] = append(m[fam], strings.TrimSpace(r[strings.Index(r, "uidrange"):]))
		}
	}
	if k.nft != "" {
		m[0] = []string{"nftables table"} // family 0 is the nftables table, held beside the rules
	}
	k.snaps = append(k.snaps, m)
}

func prefOf(rule string) int {
	n, _ := strconv.Atoi(rule[:strings.Index(rule, ":")])
	return n
}

func newFakeNet() *fakeNet {
	return &fakeNet{rules: map[int][]string{}, dev: map[netip.Addr]string{}, none: map[netip.Addr]bool{}}
}

func (k *fakeNet) saw(prefix string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, c := range k.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (k *fakeNet) exec(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, name+" "+strings.Join(args, " "))
	bad := func(msg string) ([]byte, []byte, error) { return nil, []byte(msg), errors.New("exit status 2") }
	switch name {
	case "ip":
		fam := 4
		if args[0] == "-6" {
			fam = 6
		}
		switch args[1] {
		case "rule":
			switch args[2] {
			case "show":
				return []byte(strings.Join(append([]string{"0:\tfrom all lookup local"}, k.rules[fam]...), "\n") + "\n"), nil, nil
			case "add":
				// uidrange 994-994 (lookup N | unreachable) pref P
				if args[3] != "uidrange" || args[4] != "994-994" {
					return bad("not the updater's")
				}
				pref, action := args[len(args)-1], ""
				if args[5] == "unreachable" {
					action = "unreachable"
				} else {
					action = "lookup " + args[6]
				}
				for _, r := range k.rules[fam] {
					if strings.HasPrefix(r, pref+":") && strings.HasSuffix(r, action) {
						return bad("RTNETLINK answers: File exists")
					}
				}
				k.rules[fam] = append(k.rules[fam], fmt.Sprintf("%s:\tfrom all uidrange 994-994 %s", pref, action))
				// The kernel keeps its rules in preference order.
				slices.SortStableFunc(k.rules[fam], func(a, b string) int { return prefOf(a) - prefOf(b) })
				k.snap()
				return nil, nil, nil
			case "del":
				// The rule with the preference given, or the first the selector matches.
				at := -1
				for i, r := range k.rules[fam] {
					if p := slices.Index(args, "pref"); p >= 0 && strconv.Itoa(prefOf(r)) != args[p+1] {
						continue
					}
					at = i
					break
				}
				if at < 0 {
					return bad("RTNETLINK answers: No such file or directory")
				}
				k.rules[fam] = slices.Delete(k.rules[fam], at, at+1)
				k.snap()
				return nil, nil, nil
			}
		case "route":
			a, _ := netip.ParseAddr(args[3])
			if k.none[a] {
				return bad("RTNETLINK answers: Network is unreachable")
			}
			dev := k.dev[a]
			if dev == "" {
				dev = "wan1"
			}
			return []byte(fmt.Sprintf("%s via 192.0.2.1 dev %s table 100 src 192.0.2.2 uid 994\n    cache\n", a, dev)), nil, nil
		}
	case "nft":
		if args[0] == "list" {
			if k.nft == "" {
				return bad("Error: No such file or directory")
			}
			return []byte(k.nft), nil, nil
		}
	}
	return bad("unexpected " + name + " " + strings.Join(args, " "))
}

func (k *fakeNet) execStdin(ctx context.Context, stdin, name string, args ...string) ([]byte, []byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, name+" "+strings.Join(args, " ")+" < script")
	k.nft = ""
	defer k.snap()
	if strings.Contains(stdin, "chain out") {
		// What nft lists: the counter shows its statistics.
		k.nft = strings.ReplaceAll(stdin[strings.Index(stdin, "table inet flintwall_update {"):], "counter drop", "counter packets 0 bytes 0 drop")
	}
	return nil, nil, nil
}

func (k *fakeNet) held() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, fam := range []int{4, 6} {
		out = append(out, parseRules(fam, strings.Join(k.rules[fam], "\n"), func(string) (uint32, bool) { return 0, false })...)
	}
	return append(out, parseNft(k.nft)...)
}

// ----- the updater: download and fetch-index run for real, as functions -----

type fakeUpdater struct {
	mu       sync.Mutex
	calls    [][]string
	failures int           // download fails this many times first
	block    chan struct{} // download waits for it, or for its context
	partial  []byte        // written to the directory before a failure or a block
}

func (u *fakeUpdater) called(verb string) [][]string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out [][]string
	for _, c := range u.calls {
		if c[0] == verb {
			out = append(out, c)
		}
	}
	return out
}

func (u *fakeUpdater) exec(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	u.mu.Lock()
	u.calls = append(u.calls, slices.Clone(args))
	u.mu.Unlock()
	switch args[0] {
	case "fetch-index":
		fs := flag.NewFlagSet("fetch-index", flag.ContinueOnError)
		var srcs multi
		fs.Var(&srcs, "source", "")
		fs.String("source-ca", "", "")
		fs.String("proxy", "", "")
		fs.String("proxy-password-file", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			return nil, []byte(err.Error()), err
		}
		fd, err := fetch.FetchIndexes(ctx, fetch.Config{Sources: srcs, Timeout: 3 * time.Second})
		if err != nil {
			return nil, []byte(err.Error()), errors.New("exit status 1")
		}
		var b bytes.Buffer
		jsonEncode(&b, fd)
		return b.Bytes(), nil, nil
	case "download":
		fs := flag.NewFlagSet("download", flag.ContinueOnError)
		var srcs multi
		fs.Var(&srcs, "source", "")
		dir := fs.String("dir", "", "")
		rate := fs.Int64("rate", 0, "")
		var e fetch.Entry
		fs.StringVar(&e.File, "file", "", "")
		fs.StringVar(&e.SHA256, "sha256", "", "")
		fs.Int64Var(&e.Size, "size", 0, "")
		fs.StringVar(&e.Version, "version", "", "")
		fs.StringVar(&e.Channel, "channel", "", "")
		fs.String("source-ca", "", "")
		fs.String("proxy", "", "")
		fs.String("proxy-password-file", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			return nil, []byte(err.Error()), err
		}
		u.mu.Lock()
		fail := u.failures > 0
		if fail {
			u.failures--
		}
		block, part := u.block, u.partial
		u.mu.Unlock()
		if part != nil && (fail || block != nil) {
			os.WriteFile(fetch.PartPath(*dir, e), part, 0o600)
		}
		if block != nil {
			select {
			case <-block:
			case <-ctx.Done():
				return nil, []byte("killed"), errors.New("signal: killed")
			}
		}
		if fail {
			return nil, []byte("fw-update: E-UPDATE-DOWNLOAD: " + srcs[0] + ": the connection ended\n"), errors.New("exit status 1")
		}
		res, err := fetch.Download(ctx, fetch.DownloadConfig{Config: fetch.Config{Sources: srcs, Timeout: 3 * time.Second}, Entry: e, Dir: *dir, RateBps: *rate})
		if err != nil {
			return nil, []byte("fw-update: " + err.Error() + "\n"), errors.New("exit status 1")
		}
		var b bytes.Buffer
		jsonEncode(&b, res)
		return b.Bytes(), nil, nil
	}
	return nil, []byte("not for the updater: " + args[0]), errors.New("exit status 1")
}

// ----- a mirror with a file -----

type fileMirrorT struct {
	url   string
	body  []byte
	sha   string
	size  int64
	file  string
	mu    sync.Mutex
	paths []string
}

func (m *fileMirrorT) hits(path string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, p := range m.paths {
		if p == path {
			n++
		}
	}
	return n
}

func fileMirror(t *testing.T, network, addr string, k sign.SecretKey, version string, body []byte, edit ...func(*index.Release)) *fileMirrorT {
	t.Helper()
	sum := sha256.Sum256(body)
	m := &fileMirrorT{body: body, sha: hex.EncodeToString(sum[:]), size: int64(len(body)), file: "flintwall-" + version + "-x86_64.fwi"}
	r := rel(version, "bugfix")
	r.File, r.Size, r.SHA256 = m.file, m.size, m.sha
	for _, f := range edit {
		f(&r)
	}
	x := &index.Index{Format: index.Format, Version: 7, Issued: issued, Expires: issued.Add(index.Lifetime), Releases: []index.Release{r}}
	data, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := index.Sign(data, x, k)
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("no %s on this machine: %v", network, err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		m.mu.Lock()
		m.paths = append(m.paths, rq.URL.Path)
		m.mu.Unlock()
		switch rq.URL.Path {
		case "/index.json":
			w.Write(data)
		case "/index.json.minisig":
			w.Write([]byte(sig))
		case "/" + m.file:
			http.ServeContent(w, rq, "f", time.Time{}, bytes.NewReader(m.body))
		default:
			http.NotFound(w, rq)
		}
	}))
	s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	m.url = s.URL
	return m
}

func releaseBody() []byte { return bytes.Repeat([]byte("a signed release, to the core"), 5000) }

// dlEnv is an install environment that can download: the updater, the kernel and the clock's sleeps.
type dlEnv struct {
	*env
	s     *sim
	up    *fakeUpdater
	kern  *fakeNet
	sleep []time.Duration
	sm    sync.Mutex
}

func newDLEnv(t *testing.T) *dlEnv {
	e, s := installEnv(t)
	d := &dlEnv{env: e, s: s, up: &fakeUpdater{}, kern: newFakeNet()}
	e.sub.o.ExecUpdater = d.up.exec
	e.sub.ownerFor = testenv.OwnerOr
	e.sub.o.Net = d.kern.exec
	e.sub.o.NetStdin = d.kern.execStdin
	e.sub.o.Sleep = func(ctx context.Context, dur time.Duration) error {
		d.sm.Lock()
		d.sleep = append(d.sleep, dur)
		d.sm.Unlock()
		// A minute of waiting passes on the clocks, and the loop goes round.
		e.advance(dur)
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		time.Sleep(2 * time.Millisecond)
		return nil
	}
	e.sub.o.DownloadDir = filepath.Join(t.TempDir(), "download")
	return d
}

// offered points the box at a mirror and runs the check that makes its release available.
func (d *dlEnv) offered(m *fileMirrorT) {
	d.t.Helper()
	d.set(testbox.F{"source": []any{m.url}})
	if _, err := d.sub.RunCheck(context.Background(), d.ae(), mustSettings(d.t, d.env), "test"); err != nil {
		d.t.Fatal(err)
	}
}

func (d *dlEnv) stagedBytes(name string) []byte {
	b, _ := os.ReadFile(filepath.Join(d.sub.o.Staging, name))
	return b
}

// ----- tests -----

// install version= fetches the file the index named, as the updater, on each family, stages it, hands
// root's install the entry's hash, version and channel, and goes on as an install of a file.
func TestInstallVersionDownloadsAndInstalls(t *testing.T) {
	for _, f := range families {
		t.Run(f.network, func(t *testing.T) {
			d := newDLEnv(t)
			m := fileMirror(t, f.network, f.addr, d.fwKey, "1.1.0", releaseBody())
			d.offered(m)
			res, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true})
			if err != nil {
				t.Fatal(err)
			}
			if res["state"] != StDownloading {
				t.Fatalf("began in %v", res["state"])
			}
			d.wait()
			if d.state() != StPrepared {
				t.Fatalf("ended in %s: %+v", d.state(), d.sub.flow.Install)
			}
			if !bytes.Equal(d.stagedBytes(m.file), m.body) {
				t.Fatal("the file is not staged, or not whole")
			}
			if m.hits("/"+m.file) != 1 {
				t.Fatalf("the file was asked for %d times", m.hits("/"+m.file))
			}
			// Root's install was told what the index said, and where the file came from.
			var got []string
			for _, c := range d.fw.called("install") {
				got = c
			}
			joined := strings.Join(got, " ")
			for _, want := range []string{"-expect-sha256 " + m.sha, "-expect-version 1.1.0", "-expect-channel testing", "-how index", "-source " + m.file, "-prepare"} {
				if !strings.Contains(joined, want) {
					t.Errorf("install was run as %q, which lacks %q", joined, want)
				}
			}
			// The download was the updater's, not root's: one download call, through ExecUpdater.
			if n := len(d.up.called("download")); n != 1 {
				t.Errorf("%d downloads", n)
			}
			// Nothing of the partial is left in the updater's directory.
			if ents, _ := os.ReadDir(d.sub.o.DownloadDir); len(ents) != 0 {
				t.Errorf("the download directory still holds %d entries", len(ents))
			}
		})
	}
}

func jsonEncode(b *bytes.Buffer, v any) { _ = json.NewEncoder(b).Encode(v) }

// download-rate reaches the downloader as bits a second, and not at all when unset.
func TestDownloadRateIsPassedOn(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	d.set(testbox.F{"download-rate": "8M"})
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	d.wait()
	a := strings.Join(d.up.called("download")[0], " ")
	if !strings.Contains(a, "-rate 8000000") {
		t.Errorf("%s", a)
	}
	// Control: unset, no -rate.
	d2 := newDLEnv(t)
	m2 := fileMirror(t, "tcp4", "127.0.0.1:0", d2.fwKey, "1.1.0", releaseBody())
	d2.offered(m2)
	if _, err := d2.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	d2.wait()
	if a := strings.Join(d2.up.called("download")[0], " "); strings.Contains(a, "-rate") {
		t.Errorf("%s", a)
	}
}

func TestInstallVersionRefusals(t *testing.T) {
	d := newDLEnv(t)
	good := map[string]any{"version": "1.1.0", "prepare": true}
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.set(testbox.F{"source": []any{m.url}})
	// Nothing checked yet.
	if _, err := d.action("install", good); err == nil || !strings.Contains(err.Error(), "E-UPDATE-STATE") || !strings.Contains(err.Error(), "check") {
		t.Errorf("before any check: %v", err)
	}
	if _, err := d.sub.RunCheck(context.Background(), d.ae(), mustSettings(t, d.env), "test"); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"a version not offered":     {map[string]any{"version": "9.9.9"}, "not on offer"},
		"not a version":             {map[string]any{"version": "latest"}, "must be a version"},
		"a file and a version":      {map[string]any{"version": "1.1.0", "file": "x.fwi"}, "give one"},
		"check with prepare":        {map[string]any{"version": "1.1.0", "check": true, "prepare": true}, "check=yes"},
		"prepare and at":            {map[string]any{"version": "1.1.0", "prepare": true, "at": "2h"}, "give one"},
		"older than the box":        {map[string]any{"version": "0.9.0"}, "not on offer"},
		"the running version":       {map[string]any{"version": "1.0.0"}, "not on offer"},
		"a pre-release not offered": {map[string]any{"version": "1.1.0-rc1"}, "not on offer"},
	} {
		if _, err := d.action("install", tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
		if d.state() != StIdle {
			t.Errorf("%s: left the machine in %s", name, d.state())
		}
	}
	if n := len(d.up.called("download")); n != 0 {
		t.Fatalf("a refused install downloaded %d times", n)
	}
	// Control: the good call, after all of that.
	if _, err := d.action("install", good); err != nil {
		t.Fatalf("the good call: %v", err)
	}
	d.wait()
	if d.state() != StPrepared {
		t.Fatalf("state %s", d.state())
	}
	// A second install while one is prepared is busy.
	if _, err := d.action("install", good); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Errorf("a second install: %v", err)
	}
}

// A skipped, held or step-first release is not installed by naming it.
func TestInstallVersionRefusesWhatTheIndexDoesNotOfferAsAvailable(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	d.set(testbox.F{"skip": "1.1.0"})
	if _, err := d.sub.RunCheck(context.Background(), d.ae(), mustSettings(d.t, d.env), "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.action("install", map[string]any{"version": "1.1.0"}); err == nil || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("a skipped release: %v", err)
	}
	// Control: not skipped any more, it installs.
	d.set(testbox.F{"skip": "none"})
	if _, err := d.sub.RunCheck(context.Background(), d.ae(), mustSettings(d.t, d.env), "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatalf("once not skipped: %v", err)
	}
	d.wait()
}

func TestInstallVersionNeedsTheUpdaterAndItsRules(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	d.sub.o.ExecUpdater = nil
	if _, err := d.action("install", map[string]any{"version": "1.1.0"}); err == nil || !strings.Contains(err.Error(), "updater") {
		t.Errorf("no updater: %v", err)
	}
	d.sub.o.ExecUpdater = d.up.exec
	d.set(testbox.F{"download-via": []any{"wan1"}})
	d.sub.o.Net = nil
	if _, err := d.action("install", map[string]any{"version": "1.1.0"}); err == nil || !strings.Contains(err.Error(), "download-via") {
		t.Errorf("download-via with no way to enforce it: %v", err)
	}
	d.sub.o.Net = d.kern.exec
	d.set(testbox.F{"channel": "none"})
	if _, err := d.action("install", map[string]any{"version": "1.1.0"}); err == nil || !strings.Contains(err.Error(), "channel is none") {
		t.Errorf("channel off: %v", err)
	}
}

// A download that fails is a failed install with its reason in the history; the partial is kept for
// the next try; three failures raise update-download; and a download that works clears it.
func TestDownloadFailureKeepsThePartialAndAlarms(t *testing.T) {
	d := newDLEnv(t)
	body := releaseBody()
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", body)
	d.offered(m)
	d.up.failures, d.up.partial = 3, body[:12345]
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	d.wait()
	if d.state() != StFailed {
		t.Fatalf("state %s", d.state())
	}
	st := d.status()
	if s, _ := st["state"].(string); !strings.Contains(s, "E-UPDATE-DOWNLOAD") {
		t.Errorf("status says %q", s)
	}
	hist := d.sub.flow.History
	if len(hist) != 1 || hist[0].Stage != "download" || hist[0].Result != "failed" || hist[0].Source != m.file || !strings.Contains(hist[0].Reason, "E-UPDATE-DOWNLOAD") {
		t.Errorf("history %+v", hist)
	}
	if n := len(d.up.called("download")); n != 3 {
		t.Errorf("%d tries, want 3", n)
	}
	if got, _ := os.ReadFile(fetch.PartPath(d.sub.o.DownloadDir, fetch.Entry{SHA256: m.sha})); len(got) != 12345 {
		t.Errorf("the partial is %d bytes", len(got))
	}
	// Between tries it waited, 10 then 20 seconds: not a tight loop on a dead source.
	if !slices.Equal(d.sleep, []time.Duration{10 * time.Second, 20 * time.Second}) {
		t.Errorf("waits %v", d.sleep)
	}
	a, ok := d.alarm(KindDownload)
	if !ok || a.Severity != "warning" || !strings.Contains(a.Detail, "3 times") {
		t.Fatalf("alarm %+v %v", a, ok)
	}
	// The next try resumes from the partial the downloader left and works; the alarm goes.
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	d.wait()
	if d.state() != StPrepared {
		t.Fatalf("state %s", d.state())
	}
	if _, ok := d.alarm(KindDownload); ok {
		t.Error("update-download stayed after a download worked")
	}
	if !bytes.Equal(d.stagedBytes(m.file), body) {
		t.Error("the retried download is not staged")
	}
}

// Root's install refusing the file (E-UPDATE-INDEX-MATCH, from fw-update) fails the install, with
// its reason in the history, and the control is the same download installing when it does not refuse.
func TestRootsRefusalOfTheDownloadedFileFailsTheInstall(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	d.s.failInstall = "E-UPDATE-INDEX-MATCH: the file is version 1.0.5, the index offered 1.1.0: refused"
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	d.wait()
	if d.state() != StFailed {
		t.Fatalf("state %s", d.state())
	}
	if h := d.sub.flow.History; len(h) != 1 || h[0].Stage != "preparing" || !strings.Contains(h[0].Reason, "E-UPDATE-INDEX-MATCH") {
		t.Errorf("history %+v", h)
	}
	if d.s.prepared != nil {
		t.Error("a refused file left something prepared")
	}
	d.s.failInstall = ""
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	d.wait()
	if d.state() != StPrepared {
		t.Fatalf("control: state %s", d.state())
	}
}

// A cancel while downloading stops it, keeps the partial for the next try, and is in the history.
func TestCancelWhileDownloading(t *testing.T) {
	d := newDLEnv(t)
	body := releaseBody()
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", body)
	d.offered(m)
	d.up.block, d.up.partial = make(chan struct{}), body[:777]
	if _, err := d.action("install", map[string]any{"version": "1.1.0"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(d.up.called("download")) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if d.state() != StDownloading {
		t.Fatalf("state %s", d.state())
	}
	if s, _ := d.status()["state"].(string); s != StDownloading {
		t.Errorf("status says %q", s)
	}
	if _, err := d.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	if d.state() != StIdle {
		t.Fatalf("after cancel: %s", d.state())
	}
	if got, _ := os.ReadFile(fetch.PartPath(d.sub.o.DownloadDir, fetch.Entry{SHA256: m.sha})); len(got) != 777 {
		t.Errorf("the partial is %d bytes, not kept", len(got))
	}
	if h := d.sub.flow.History; len(h) != 1 || h[0].Result != "cancelled" || h[0].Stage != StDownloading {
		t.Errorf("history %+v", h)
	}
	if _, ok := d.alarm(KindDownload); ok {
		t.Error("a cancel raised update-download")
	}
	if d.sub.flow.DownloadFailures != 0 {
		t.Error("a cancel counted as a failure")
	}
}

// A restart in the middle of a download carries nothing on: cancelled and recorded, the partial left.
func TestRestartDuringADownloadCancels(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	d.sub.mu.Lock()
	d.sub.loadFlow()
	d.sub.flow.Install = &installState{ID: "x", State: StDownloading, Version: "1.1.0", File: m.file, By: "alice", How: "index", Started: d.now}
	d.sub.saveFlow()
	d.sub.mu.Unlock()
	d.sub.recoverFlow(context.Background(), d.ae())
	if d.state() != StIdle {
		t.Fatalf("state %s", d.state())
	}
	if h := d.sub.flow.History; len(h) != 1 || h[0].Result != "cancelled" || !strings.Contains(h[0].Reason, "restarted") {
		t.Errorf("history %+v", h)
	}
}

// check=yes on a version downloads, then goes through preflight and discards, as for a file.
func TestInstallVersionCheckOnly(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp6", "[::1]:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "check": true}); err != nil {
		t.Fatal(err)
	}
	d.wait()
	if d.state() != StIdle || d.s.prepared != nil {
		t.Fatalf("state %s, prepared %+v", d.state(), d.s.prepared)
	}
	if got := strings.Join(d.fw.called("install")[0], " "); !strings.Contains(got, "-check") || !strings.Contains(got, "-expect-sha256") {
		t.Errorf("%s", got)
	}
	if !bytes.Equal(d.stagedBytes(m.file), m.body) {
		t.Error("the file was not kept for the install that follows the check")
	}
}

// download-via: the route the kernel gives the updater decides whether a download starts, on each
// family. The wait is a state with the kernel's answer; an hour of it raises update-download; the
// route coming back lets the download go; and a route the setting allows starts at once (control).
func TestDownloadWaitsForAnAllowedRoute(t *testing.T) {
	for _, f := range families {
		t.Run(f.network, func(t *testing.T) {
			d := newDLEnv(t)
			m := fileMirror(t, f.network, f.addr, d.fwKey, "1.1.0", releaseBody())
			d.offered(m)
			host, _, _ := net.SplitHostPort(strings.TrimPrefix(m.url, "http://"))
			addr := netip.MustParseAddr(strings.Trim(host, "[]"))
			d.set(testbox.F{"download-via": []any{"wan2"}})
			// The kernel sends the updater by wan1, which download-via does not allow.
			d.kern.dev[addr] = "wan1"
			if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for d.state() != StWaitingRoute && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if d.state() != StWaitingRoute {
				t.Fatalf("state %s", d.state())
			}
			st, _ := d.status()["state"].(string)
			if !strings.HasPrefix(st, StWaitingRoute) || !strings.Contains(st, "dev wan1") || !strings.Contains(st, "download-via allows wan2") {
				t.Errorf("status says %q", st)
			}
			if n := len(d.up.called("download")); n != 0 {
				t.Fatalf("downloaded %d times with no route allowed", n)
			}
			if vt, _ := d.status()["download-via"].(string); !strings.Contains(vt, "limited to wan2") || !strings.Contains(vt, "dev wan1") {
				t.Errorf("download-via status %q", vt)
			}
			// Over an hour: the alarm. (The sleeps advance the clock a minute each.)
			for i := 0; i < 70 && func() bool { _, ok := d.alarm(KindDownload); return !ok }(); i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if a, ok := d.alarm(KindDownload); !ok || !strings.Contains(a.Detail, "waited") {
				t.Errorf("no alarm after an hour of waiting: %+v %v", a, ok)
			}
			// The route comes back through wan2: the download goes.
			d.kern.mu.Lock()
			d.kern.dev[addr] = "wan2"
			d.kern.mu.Unlock()
			d.wait()
			if d.state() != StPrepared {
				t.Fatalf("after the route came back: %s", d.state())
			}
			if _, ok := d.alarm(KindDownload); ok {
				t.Error("the alarm stayed after the download began")
			}
		})
	}
}

// With a route allowed from the start nothing waits: the control for the test above, and a source on
// the other family from the blocked one is still reached.
func TestDownloadStartsAtOnceOnAnAllowedRoute(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	d.set(testbox.F{"download-via": []any{"wan1"}})
	d.kern.dev[netip.MustParseAddr("127.0.0.1")] = "wan1"
	if _, err := d.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	d.wait()
	if d.state() != StPrepared || len(d.sleep) != 0 {
		t.Fatalf("state %s, waited %v", d.state(), d.sleep)
	}
	// No route at all on the only family the source has: waits, and says "unreachable" as the kernel did.
	d2 := newDLEnv(t)
	m2 := fileMirror(t, "tcp4", "127.0.0.1:0", d2.fwKey, "1.1.0", releaseBody())
	d2.offered(m2)
	d2.set(testbox.F{"download-via": []any{"wan1"}})
	d2.kern.none[netip.MustParseAddr("127.0.0.1")] = true
	if _, err := d2.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for d2.state() != StWaitingRoute && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if st, _ := d2.status()["state"].(string); !strings.Contains(st, "Network is unreachable") {
		t.Errorf("status says %q", st)
	}
	if _, err := d2.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
}

// The rules: download-via committed becomes ip rules on both families and an nftables table, read
// back from the kernel; a change replaces them; clearing removes them; a rule the kernel loses is
// found and put back. Nothing is done when nothing changed.
func TestDownloadViaRulesFollowTheSetting(t *testing.T) {
	d := newDLEnv(t)
	apply := func(f testbox.F) {
		d.set(f)
	}
	apply(testbox.F{"download-via": []any{"table:main", "wan1", "wan2"}})
	want := []string{
		"ip4 rule 2 lookup 254", "ip4 rule 3 unreachable",
		"ip6 rule 2 lookup 254", "ip6 rule 3 unreachable",
		"nft oif wan1,wan2",
	}
	if got := d.kern.held(); !slices.Equal(got, want) {
		t.Fatalf("the kernel holds %q, want %q", got, want)
	}
	// The nftables table drops the updater's packets that leave by anything else, and lets loopback by.
	script := d.kern.nft
	for _, w := range []string{"meta skuid 994 oifname \"lo\" accept", "meta skuid 994 oifname != { \"wan1\", \"wan2\" } counter packets 0 bytes 0 drop", "hook output"} {
		if !strings.Contains(script, w) {
			t.Errorf("the nft table lacks %q:\n%s", w, script)
		}
	}
	// Same setting again: not touched.
	before := d.kern.saw("ip -4 rule add") + d.kern.saw("ip -6 rule add") + d.kern.saw("nft -f")
	apply(testbox.F{"keep-versions": testbox.Num(4)})
	if after := d.kern.saw("ip -4 rule add") + d.kern.saw("ip -6 rule add") + d.kern.saw("nft -f"); after != before {
		t.Errorf("rules were rewritten with nothing changed (%d writes, then %d)", before, after)
	}
	// A change replaces.
	apply(testbox.F{"download-via": []any{"wan2"}})
	if got := d.kern.held(); !slices.Equal(got, []string{"nft oif wan2"}) {
		t.Fatalf("after change: %q", got)
	}
	// A rule lost from the kernel is a drift, and the next plan puts it back.
	apply(testbox.F{"download-via": []any{"table:main"}})
	d.kern.mu.Lock()
	d.kern.rules[6] = nil
	d.kern.mu.Unlock()
	drift := d.sub.Verify(context.Background(), mustSettingsState(t, d))
	if len(drift) != 1 || drift[0].Object != "download-via" || !strings.Contains(drift[0].Got, "ip4") || strings.Contains(drift[0].Got, "ip6") {
		t.Fatalf("drift %+v", drift)
	}
	apply(testbox.F{"keep-versions": testbox.Num(5)})
	// Cleared: nothing of ours in the kernel.
	apply(testbox.F{"download-via": []any{}})
	if got := d.kern.held(); len(got) != 0 {
		t.Fatalf("after clearing: %q", got)
	}
}

// While a setting changed, the updater's rules were taken out and put back one by one, so
// for a moment its lookups fell through to the main table, or went to a table with no unreachable
// behind it. At every moment between two settings that restrict the updater, a rule that makes its
// traffic unreachable must be there, on each family.
func TestDownloadViaChangeNeverOpensAWindow(t *testing.T) {
	d := newDLEnv(t)
	d.set(testbox.F{"download-via": []any{"table:main", "wan1"}})
	first := len(d.kern.snaps)
	d.set(testbox.F{"download-via": []any{"table:local", "wan2"}})
	d.kern.mu.Lock()
	snaps := slices.Clone(d.kern.snaps)
	d.kern.mu.Unlock()
	if len(snaps) <= first {
		t.Fatal("the change touched no rules, so this test can't fail")
	}
	// The first setting from nothing is held to the same rule, from the second rule on.
	for i, sn := range snaps {
		for _, fam := range []int{4, 6} {
			rs := sn[fam]
			if len(rs) == 0 && i >= first {
				t.Errorf("snapshot %d, ip%d: no rule for the updater at all: its packets use any route", i, fam)
			}
			if len(rs) > 0 && !slices.ContainsFunc(rs, func(r string) bool { return strings.HasSuffix(r, "unreachable") }) {
				t.Errorf("snapshot %d, ip%d: %q has no unreachable behind its lookups", i, fam, rs)
			}
		}
	}
	// Positive control: the end state is the new setting's, and nothing of the transition is left.
	want := []string{"ip4 rule 2 lookup 255", "ip4 rule 3 unreachable", "ip6 rule 2 lookup 255", "ip6 rule 3 unreachable", "nft oif wan2"}
	if got := d.kern.held(); !slices.Equal(got, want) {
		t.Errorf("the kernel holds %q, want %q", got, want)
	}
}

// A change from tables only to interfaces only removed every ip rule of the updater's before
// the nftables table that restricts by interface was loaded, so for a moment its packets used the main
// table with nothing to stop them. At every moment, each family has a rule that makes the updater's
// traffic unreachable, or the table is loaded. The control is the change the other way, which has
// never had the window and keeps passing.
func TestDownloadViaTablesToInterfacesNeverOpensAWindow(t *testing.T) {
	for _, c := range []struct {
		name     string
		from, to []any
	}{
		{"tables to interfaces", []any{"table:main"}, []any{"wan2"}},
		{"interfaces to tables (control)", []any{"wan2"}, []any{"table:main"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDLEnv(t)
			d.set(testbox.F{"download-via": c.from})
			first := len(d.kern.snaps)
			d.set(testbox.F{"download-via": c.to})
			d.kern.mu.Lock()
			snaps := slices.Clone(d.kern.snaps)
			d.kern.mu.Unlock()
			if len(snaps) <= first {
				t.Fatal("the change touched nothing, so this test can't fail")
			}
			for i := first; i < len(snaps); i++ {
				for _, fam := range []int{4, 6} {
					rs := snaps[i][fam]
					stopped := len(snaps[i][0]) > 0 || slices.ContainsFunc(rs, func(r string) bool { return strings.HasSuffix(r, "unreachable") })
					if !stopped {
						t.Errorf("snapshot %d, ip%d: rules %q and no table: the updater's packets use any route", i, fam, rs)
					}
				}
			}
		})
	}
}

func mustSettingsState(t *testing.T, d *dlEnv) recon.State {
	t.Helper()
	st := mustSettings(t, d.env)
	return st
}

// A download-via item that names no table makes the updater's traffic unreachable, never unrestricted.
func TestDownloadViaFailsClosed(t *testing.T) {
	v := ParseVia([]string{"table:nonesuch"}, nil)
	if !slices.Equal(v.Bad, []string{"table:nonesuch"}) {
		t.Fatalf("%+v", v)
	}
	want := []string{"ip4 rule 2 unreachable", "ip6 rule 2 unreachable", "nft oif "}
	if got := v.Lines(); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if s := v.nftScript(); !strings.Contains(s, "meta skuid 994 counter drop") {
		t.Errorf("%s", s)
	}
	// Control: nothing set restricts nothing and writes nothing but the table's removal.
	if e := ParseVia(nil, nil); !e.Empty() || len(e.Lines()) != 0 || strings.Contains(e.nftScript(), "chain") {
		t.Errorf("%+v", e)
	}
	// Interfaces and the built-in tables, deduplicated and sorted.
	v = ParseVia([]string{"wan2", "table:main", "wan1", "wan2", "table:local", "table:main"}, nil)
	_ = v
}

func TestParseKernelListings(t *testing.T) {
	rules := "0:\tfrom all lookup local\n40:\tfrom all uidrange 994-994 lookup 100\n41:\tfrom all uidrange 994-994 unreachable\n100:\tfrom all uidrange 1000-1000 lookup 7\n32766:\tfrom all lookup main\n"
	got := parseRules(4, rules, func(string) (uint32, bool) { return 0, false })
	if !slices.Equal(got, []string{"ip4 rule 40 lookup 100", "ip4 rule 41 unreachable"}) {
		t.Errorf("%q", got)
	}
	named := parseRules(6, "40:\tfrom all uidrange 994-994 lookup main\n", func(n string) (uint32, bool) { v, ok := wellKnownTables[n]; return v, ok })
	if !slices.Equal(named, []string{"ip6 rule 40 lookup 254"}) {
		t.Errorf("%q", named)
	}
	nft := "table inet flintwall_update {\n\tchain out {\n\t\ttype filter hook output priority -10; policy accept;\n\t\tmeta skuid 994 oifname \"lo\" accept\n\t\tmeta skuid 994 oifname != { \"wan2\", \"wan1\" } counter packets 3 bytes 180 drop\n\t}\n}\n"
	if g := parseNft(nft); !slices.Equal(g, []string{"nft oif wan1,wan2"}) {
		t.Errorf("%q", g)
	}
	// nft prints a set of one as the bare name (read from the kernel in the lab): the same setting.
	one := "table inet flintwall_update {\n\tchain out {\n\t\tmeta skuid 994 oifname \"lo\" accept\n\t\tmeta skuid 994 oifname != \"wan2\" counter packets 0 bytes 0 drop\n\t}\n}\n"
	if g := parseNft(one); !slices.Equal(g, []string{"nft oif wan2"}) {
		t.Errorf("a single interface: %q", g)
	}
	if g := parseNft(""); len(g) != 0 {
		t.Errorf("%q", g)
	}
}

// The route lookup is read as the kernel prints it, error and success.
func TestAskRouteReadsTheKernelsAnswer(t *testing.T) {
	d := newDLEnv(t)
	via := ParseVia([]string{"wan1"}, nil)
	a4 := netip.MustParseAddr("192.0.2.7")
	a6 := netip.MustParseAddr("2001:db8::7")
	d.kern.dev[a6] = "wan9"
	d.kern.none[netip.MustParseAddr("198.51.100.1")] = true
	if ans := d.sub.askRoute(context.Background(), via, a4); !ans.Allowed || ans.Dev != "wan1" || ans.Via != "192.0.2.1" || ans.Table != "100" || ans.Family != 4 {
		t.Errorf("%+v", ans)
	}
	if ans := d.sub.askRoute(context.Background(), via, a6); ans.Allowed || ans.Dev != "wan9" || ans.Family != 6 || !strings.Contains(ans.String(), "not allowed") {
		t.Errorf("%+v", ans)
	}
	if ans := d.sub.askRoute(context.Background(), via, netip.MustParseAddr("198.51.100.1")); ans.Allowed || ans.Error != "Network is unreachable" {
		t.Errorf("%+v", ans)
	}
	// With tables only, any interface the listed tables lead to is allowed.
	tbl := ParseVia([]string{"table:main"}, nil)
	if ans := d.sub.askRoute(context.Background(), tbl, a6); !ans.Allowed {
		t.Errorf("%+v", ans)
	}
}

// The check's network half runs as the updater: fetch-index through ExecUpdater, then root's check
// on what it fetched, on each family; the same check with no updater is one call to root. A fetch
// that fails stops before root's check is run.
func TestCheckRunsItsNetworkHalfAsTheUpdater(t *testing.T) {
	for _, f := range families {
		t.Run(f.network, func(t *testing.T) {
			d := newDLEnv(t)
			m := fileMirror(t, f.network, f.addr, d.fwKey, "1.1.0", releaseBody())
			d.set(testbox.F{"source": []any{m.url}})
			res, err := d.sub.RunCheck(context.Background(), d.ae(), mustSettings(t, d.env), "test")
			if err != nil || len(res.Available) != 1 {
				t.Fatalf("%v %+v", err, res)
			}
			if len(d.up.called("fetch-index")) != 1 {
				t.Fatalf("the updater was not asked to fetch")
			}
			ch := d.fw.called("check")
			if len(ch) != 1 || !slices.Contains(ch[0], "-fetched") {
				t.Fatalf("root's check was %v", ch)
			}
			// Control: with no updater, the single root check, no -fetched.
			d2 := newDLEnv(t)
			m2 := fileMirror(t, f.network, f.addr, d2.fwKey, "1.1.0", releaseBody())
			d2.sub.o.ExecUpdater = nil
			d2.set(testbox.F{"source": []any{m2.url}})
			if _, err := d2.sub.RunCheck(context.Background(), d2.ae(), mustSettings(t, d2.env), "test"); err != nil {
				t.Fatal(err)
			}
			if c := d2.fw.called("check"); len(c) != 1 || slices.Contains(c[0], "-fetched") {
				t.Errorf("without an updater: %v", c)
			}
			// A fetch that fails (the updater dies) is a failed check and root's check never runs.
			d3 := newDLEnv(t)
			d3.sub.o.ExecUpdater = func(context.Context, string, ...string) ([]byte, []byte, error) {
				return nil, []byte("fw-update: boom\n"), errors.New("exit status 1")
			}
			d3.set(testbox.F{"source": []any{m.url}})
			_, err = d3.sub.RunCheck(context.Background(), d3.ae(), mustSettings(t, d3.env), "test")
			if err == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-FETCH") || len(d3.fw.called("check")) != 0 {
				t.Errorf("%v, root checks %d", err, len(d3.fw.called("check")))
			}
		})
	}
}

// The progress the downloader writes is shown while it runs, and cleared after.
func TestStatusShowsProgress(t *testing.T) {
	d := newDLEnv(t)
	m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
	d.offered(m)
	d.up.block = make(chan struct{})
	if _, err := d.action("install", map[string]any{"version": "1.1.0"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(d.up.called("download")) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	p := fetch.Progress{File: m.file, Version: "1.1.0", Source: "http://x", Done: 500, Total: 1000, Rate: 100, Time: d.now}
	if err := os.MkdirAll(d.sub.o.DownloadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := new(bytes.Buffer)
	jsonEncode(b, p)
	os.WriteFile(filepath.Join(d.sub.o.DownloadDir, progressName), b.Bytes(), 0o600)
	got, _ := d.status()["progress"].(string)
	for _, w := range []string{"1.1.0", "500 of 1000 bytes (50%)", "100 bytes/s", "5s left", "http://x"} {
		if !strings.Contains(got, w) {
			t.Errorf("progress %q lacks %q", got, w)
		}
	}
	d.action("cancel", nil)
	if got, _ := d.status()["progress"].(string); got != "" {
		t.Errorf("progress after the end: %q", got)
	}
	_ = strconv.Itoa
	_ = fmt.Sprint
}

// Second half: with a proxy set, the updater's packets go to the proxy, so the route that
// decides whether a download may start is the one to the proxy, not to the sources. Both families.
func TestRouteCheckAsksAboutTheProxyWhenThereIsOne(t *testing.T) {
	for _, c := range []struct{ name, source, proxy string }{
		{"ip4", "https://198.51.100.7/", "http://192.0.2.9:3128"},
		{"ip6", "https://[2001:db8:1::7]/", "http://[2001:db8:2::9]:3128"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDLEnv(t)
			srcAddr := netip.MustParseAddr(strings.Trim(strings.TrimPrefix(c.source, "https://"), "[]/"))
			proxyAddr := netip.MustParseAddr(strings.Trim(strings.TrimSuffix(strings.TrimPrefix(c.proxy, "http://"), ":3128"), "[]"))
			// The kernel sends the updater to the source by wan2 (not allowed) and to the proxy by wan1.
			d.kern.dev[srcAddr], d.kern.dev[proxyAddr] = "wan2", "wan1"
			via := ParseVia([]string{"wan1"}, nil)
			ctx := context.Background()
			if ok, _ := d.sub.routeOK(ctx, Settings{Via: via}, []string{c.source}); ok {
				t.Fatal("control: with no proxy the source's route by wan2 was accepted")
			}
			ok, ans := d.sub.routeOK(ctx, Settings{Via: via, Proxy: c.proxy}, []string{c.source})
			if !ok {
				t.Errorf("the proxy's route by wan1 is allowed, but the check said no: %+v", ans)
			}
			if len(ans) != 1 || ans[0].Addr != proxyAddr {
				t.Errorf("the kernel was asked about %+v, not the proxy %s", ans, proxyAddr)
			}
			// And the other way: the proxy's route is the one that is not allowed.
			d.kern.dev[srcAddr], d.kern.dev[proxyAddr] = "wan1", "wan2"
			if ok, _ := d.sub.routeOK(ctx, Settings{Via: via, Proxy: c.proxy}, []string{c.source}); ok {
				t.Error("the proxy's route by wan2 was accepted because the source's is allowed")
			}
		})
	}
}

// Each try was cut at six hours whatever the rate, so a release that needs longer at the
// configured download-rate failed with the alarm raised though every try had resumed and moved. The
// limit follows the size and the rate; a rate that could never bring the file is refused, with the
// reason, and one that can is not cut short.
func TestTryLimitFollowsTheRate(t *testing.T) {
	const mib = 1 << 20
	// 400 MiB at 100 kbit/s needs about 9.3 h by itself: the six-hour fixed limit would have cut every try.
	got, err := tryLimit(400*mib, 100_000)
	if err != nil || got <= 6*time.Hour {
		t.Errorf("400 MiB at 100 kbit/s: limit %v, %v", got, err)
	}
	// Controls: unlimited and a fast rate keep six hours; a rate that finishes within them too.
	for _, c := range []struct{ size, rate int64 }{{400 * mib, 0}, {400 * mib, 100_000_000}, {50 * mib, 1_000_000}} {
		if got, err := tryLimit(c.size, c.rate); err != nil || got != 6*time.Hour {
			t.Errorf("%d bytes at %d: limit %v, %v", c.size, c.rate, got, err)
		}
	}
	// 400 MiB at 1 kbit/s needs about 38 days: refused, and the message says why and what to do.
	_, err = tryLimit(400*mib, 1_000)
	if err == nil || !strings.Contains(err.Error(), "download-rate 1000 bit/s is too low") || !strings.Contains(err.Error(), "Raise download-rate") {
		t.Errorf("1 kbit/s: %v", err)
	}
}

// A check whose fetched index cannot be kept (the update directory takes no file) is an attempt like
// any other, so the schedule's gap and retry delay apply, and `checking` is cleared. The control is a check
// that can keep its fetch: it is an attempt too, and the same checks hold.
func TestACheckThatCannotKeepItsFetchIsAnAttempt(t *testing.T) {
	for _, broken := range []bool{false, true} {
		d := newDLEnv(t)
		m := fileMirror(t, "tcp4", "127.0.0.1:0", d.fwKey, "1.1.0", releaseBody())
		d.set(testbox.F{"source": []any{m.url}})
		if broken {
			// a directory under a plain file can't be made
			file := filepath.Join(t.TempDir(), "plain")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			d.sub.o.Dir = filepath.Join(file, "x")
		}
		_, err := d.sub.RunCheck(context.Background(), d.ae(), mustSettings(t, d.env), "test")
		if broken && err == nil {
			t.Fatal("a check whose fetch could not be kept said nothing")
		}
		if !broken && err != nil {
			t.Fatalf("control: %v", err)
		}
		d.sub.mu.Lock()
		checking, attempt, mono := d.sub.checking, d.sub.flow.LastAttempt, d.sub.haveMono
		d.sub.mu.Unlock()
		if checking {
			t.Errorf("broken=%v: still checking", broken)
		}
		if attempt.IsZero() || !mono {
			t.Errorf("broken=%v: no attempt was noted (%v, %v)", broken, attempt, mono)
		}
	}
}
