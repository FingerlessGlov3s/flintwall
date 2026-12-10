//go:build linux

// Package nettest runs the real flintwalld on the real kernel, in network namespaces, and
// checks what it did by reading the kernel with iproute2 and traffic, never with the
// product's own code: a check has to read the value it claims to check.
//
// It needs root and FLINTWALL_BIN, a directory holding flintwalld and flint, and fails
// rather than skips without them when FLINTWALL_NETTEST=1 asks for it. See README.md.
package nettest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

var nsCounter atomic.Int64

// runTag keeps one run's namespaces, cables and files apart from another's on the same VM,
// so two suites can share it. FLINTWALL_NETTEST_RUN names it; the default is empty.
var runTag = os.Getenv("FLINTWALL_NETTEST_RUN")

// requireLab stops a test that can't run here. Where FLINTWALL_NETTEST=1 says this is the
// lab, a missing tool is a failure, so nothing is quietly skipped.
func requireLab(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("FLINTWALL_BIN")
	if bin == "" || os.Getuid() != 0 {
		if os.Getenv("FLINTWALL_NETTEST") == "1" {
			t.Fatal("FLINTWALL_NETTEST=1, but this isn't root with FLINTWALL_BIN set")
		}
		// FLINTWALL_TEST_PRIVILEGED=1 does not make this fail: the built daemon in FLINTWALL_BIN is the lab's
		// tier, which a VM job that runs the unit tests does not have.
		if os.Getuid() != 0 && testenv.Strict() {
			t.Fatal("FLINTWALL_TEST_PRIVILEGED=1, but this isn't root")
		}
		t.Skip("lab tier: needs root and FLINTWALL_BIN, a directory of the built programs: see README.md")
	}
	return bin
}

// prereq stops a test whose tool or setup is missing here. It is the one place a missing
// prerequisite is decided, so none skips quietly. Under FLINTWALL_NETTEST=1, the lab,
// it fails, as requireLab does, and a lab image that has lost a package shows red. A run that
// accepts the gap says so with FLINTWALL_ALLOW_SKIPS=1, and then it is a skip the wrappers
// list and count. Outside the lab it is a plain skip.
func prereq(t testing.TB, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	if os.Getenv("FLINTWALL_NETTEST") == "1" && os.Getenv("FLINTWALL_ALLOW_SKIPS") != "1" {
		t.Fatalf("prerequisite missing, and FLINTWALL_NETTEST=1 doesn't skip: %s (FLINTWALL_ALLOW_SKIPS=1 accepts it)", msg)
	}
	t.Skip(msg)
}

func run(t testing.TB, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func try(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// NS is a network namespace.
type NS struct {
	t    testing.TB
	Name string
}

func newNS(t testing.TB, role string) *NS {
	t.Helper()
	if err := testenv.NetnsError(); err != nil {
		if testenv.Strict() {
			t.Fatalf("FLINTWALL_TEST_PRIVILEGED=1, but ip netns add fails here: %v", err)
		}
		prereq(t, "needs a network namespace, and ip netns add fails here: %v", err)
	}
	name := fmt.Sprintf("ft%s%d-%s", runTag, nsCounter.Add(1), role)
	gone := func() {
		// Whatever is left in it goes with it.
		if pids, _ := try("ip", "netns", "pids", name); pids != "" {
			for _, p := range strings.Fields(pids) {
				exec.Command("kill", "-9", p).Run()
			}
		}
		exec.Command("ip", "netns", "del", name).Run()
		clearDeadDhcpcdFiles()
	}
	// A run that was killed, as a test timing out is, leaves its namespaces behind, and the next run
	// numbers its own the same way: one left over goes first, so it can't fail the next test.
	if _, err := os.Stat("/run/netns/" + name); err == nil {
		t.Logf("removing a namespace %s left by an earlier run", name)
		gone()
	}
	run(t, "ip", "netns", "add", name)
	n := &NS{t: t, Name: name}
	t.Cleanup(gone)
	n.Run("ip", "link", "set", "lo", "up")
	// Duplicate address detection would make every IPv6 check wait. Tests of DAD turn it on.
	n.Run("sysctl", "-qw", "net.ipv6.conf.all.accept_dad=0", "net.ipv6.conf.default.accept_dad=0")
	return n
}

// Run runs a command inside the namespace.
func (n *NS) Run(name string, args ...string) string {
	n.t.Helper()
	return run(n.t, "ip", append([]string{"netns", "exec", n.Name, name}, args...)...)
}

// Try runs a command inside the namespace, and hands back what happened.
func (n *NS) Try(name string, args ...string) (string, error) {
	return try("ip", append([]string{"netns", "exec", n.Name, name}, args...)...)
}

// IP runs ip inside the namespace.
func (n *NS) IP(args ...string) string {
	n.t.Helper()
	return n.Run("ip", args...)
}

// Veth makes a cable between two namespaces.
func veth(t testing.TB, a *NS, an string, b *NS, bn string) {
	t.Helper()
	tmp := fmt.Sprintf("v%s%d", runTag, nsCounter.Add(1))
	run(t, "ip", "link", "add", tmp+"a", "type", "veth", "peer", "name", tmp+"b")
	run(t, "ip", "link", "set", tmp+"a", "netns", a.Name, "name", an)
	run(t, "ip", "link", "set", tmp+"b", "netns", b.Name, "name", bn)
	a.IP("link", "set", an, "up")
	b.IP("link", "set", bn, "up")
}

// LinkJSON reads one interface with ip -d -j, the independent view of the kernel.
func (n *NS) LinkJSON(name string) map[string]any {
	n.t.Helper()
	var out []map[string]any
	if err := json.Unmarshal([]byte(n.IP("-d", "-j", "link", "show", "dev", name)), &out); err != nil || len(out) != 1 {
		n.t.Fatalf("ip -d -j link show %s: %v", name, err)
	}
	return out[0]
}

// Has reports whether an interface exists.
func (n *NS) Has(name string) bool {
	_, err := n.Try("ip", "link", "show", "dev", name)
	return err == nil
}

// Index reads an interface's ifindex from the kernel.
func (n *NS) Index(name string) int {
	n.t.Helper()
	return int(n.LinkJSON(name)["ifindex"].(float64))
}

// MTU reads an interface's MTU from the kernel.
func (n *NS) MTU(name string) int {
	n.t.Helper()
	return int(n.LinkJSON(name)["mtu"].(float64))
}

// Addrs reads an interface's addresses from the kernel.
func (n *NS) Addrs(name string) []string {
	n.t.Helper()
	var out []struct {
		AddrInfo []struct {
			Local     string `json:"local"`
			Prefixlen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(n.IP("-j", "addr", "show", "dev", name)), &out); err != nil {
		n.t.Fatal(err)
	}
	var addrs []string
	for _, l := range out {
		for _, a := range l.AddrInfo {
			addrs = append(addrs, fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
		}
	}
	return addrs
}

// Sysctl reads a sysctl in the namespace.
func (n *NS) Sysctl(name string) string {
	n.t.Helper()
	return strings.TrimSpace(n.Run("sysctl", "-n", name))
}

// Ping sends a few pings and reports whether they all came back: ping exits 0 when any one does,
// so the summary line is read.
func (n *NS) Ping(addr string) bool {
	args := []string{"-c", "3", "-i", "0.2", "-W", "1", "-q", addr}
	if strings.Contains(addr, ":") {
		args = append([]string{"-6"}, args...)
	}
	out, err := n.Try("ping", args...)
	return pingAll(out, err)
}

// Box is a running flintwalld in a namespace, with its own state directory.
type Box struct {
	movedMu sync.Mutex
	moved   map[string]string // row id to the table Add put it in, for the IPv4 and IPv6 tables, so a Set or Del that names the other family's table still finds it
	NS     *NS
	t      testing.TB
	bin    string
	dir    string
	socket string
	cmd    *exec.Cmd
	stderr *lockedBuffer // written by os/exec's copy goroutine while Log reads it
	client *http.Client
	Args   []string
	// shipped is a box run by the shipped build, which has no test-only flag such as --cmdline-file.
	shipped bool
	Env    []string // more of the daemon's environment, such as TZ
	// Pre is a shell command run in the daemon's mount namespace before it starts. ip netns exec
	// gives the process a fresh /sys, which has no cgroup2 mount in it; a box that needs cgroups
	// mounts them back here.
	Pre string
}

func newBox(t *testing.T, role string) *Box {
	t.Helper()
	bin := requireLab(t)
	dir, err := os.MkdirTemp("", "fwnet")
	if err != nil {
		t.Fatal(err)
	}
	var kept *Box
	t.Cleanup(func() {
		// FLINTWALL_KEEP_ON_FAIL keeps a failed test's box directory, its config, state and run
		// directory, for looking at afterwards, and prints the end of the daemon's log (A-3833: a
		// start that took too long left nothing to read).
		if t.Failed() && os.Getenv("FLINTWALL_KEEP_ON_FAIL") != "" {
			t.Logf("kept the box's directory %s", dir)
			if kept != nil {
				lines := strings.Split(kept.Log(), "\n")
				if len(lines) > 120 {
					lines = lines[len(lines)-120:]
				}
				t.Logf("the daemon's log, its last lines:\n%s", strings.Join(lines, "\n"))
			}
			return
		}
		os.RemoveAll(dir)
	})
	// As on the image, where /var/lib/flintwall is 0755: a daemon that drops to its own user, such
	// as chronyd, can pass through to its own directory, and list nothing on the way.
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "root"), 0o711); err != nil {
		t.Fatal(err)
	}
	// With no firewall in the way: only the firewall's own tests want one. See newFWBox.
	b := &Box{NS: newNS(t, role), t: t, bin: bin, dir: dir, socket: filepath.Join(dir, "api.sock"), Args: []string{"--no-firewall"}}
	b.client = unixClient(b.socket)
	kept = b
	t.Cleanup(b.Stop)
	return b
}

func unixClient(socket string) *http.Client {
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}
}

// keaUser is the image's kea account as uid:gid (image/build/build-rootfs.sh), which every box's Kea
// runs as, whatever the VM numbers its own kea account.
const keaUser = "103:104"

// Start runs the daemon inside the namespace, in its own UTS namespace, so the box running
// the tests keeps its own name.
func (b *Box) Start() {
	b.t.Helper()
	b.stderr = &lockedBuffer{}
	args := []string{"--uts", filepath.Join(b.bin, "flintwalld"),
		"--root", filepath.Join(b.dir, "root"), "--socket", b.socket, "--hostname-file", filepath.Join(b.dir, "hostname"),
		"--key-file", filepath.Join(b.dir, "keys", "master.key"), "--safe-mode-grace", "10s", "--iproute-dir", filepath.Join(b.dir, "iproute2"),
		"--hook", filepath.Join(b.bin, "flintwall-hook"), "--hook-socket", filepath.Join(b.dir, "hook.sock"), "--wan-run-dir", filepath.Join(b.dir, "wan"),
		"--bird-run-dir", filepath.Join(b.dir, "bird-run"), "--check-state-file", filepath.Join(b.dir, "check-state.json")}
	// Kea runs as its own user, which has to reach its files and the hook: the box's directory is
	// traversable, and the hook is copied out of the tests' own directory.
	os.Chmod(b.dir, 0o711)
	if hook, err := os.ReadFile(filepath.Join(b.bin, "flintwall-kea-hook")); err == nil {
		os.WriteFile(filepath.Join(b.dir, "flintwall-kea-hook"), hook, 0o755)
	}
	args = append(args, "--kea-run-dir", filepath.Join(b.dir, "kea", "run"), "--kea-data-dir", filepath.Join(b.dir, "kea", "db"),
		"--kea-legal-dir", filepath.Join(b.dir, "kea", "legal"), "--kea-hook", filepath.Join(b.dir, "flintwall-kea-hook"),
		"--kea-hook-socket", filepath.Join(b.dir, "kea-hook.sock"))
	// Kea runs as the image's kea account, by number: a lab VM's own kea account is numbered by its
	// distribution, and on the net VMs it is uid 107, the image's pairing helper, whose output chain
	// drops everything, so kea-dhcp6 answered nothing on a box with its firewall on (A-5651).
	// TestNetHarnessRunsKeaAsTheImage holds these to image/build/build-rootfs.sh.
	if !slices.Contains(b.Args, "--kea-user") {
		args = append(args, "--kea-user", keaUser)
	}
	// The connection log is flintwall-connlog, the suite's own build, run as on a box: as uid and gid
	// 992 with no capabilities (A-765), so it's copied where that user can reach it. There's no other
	// engine (A-802): a firewall box without it would make no records, so it's needed.
	if helper, err := os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "flintwall-connlog")); err == nil {
		os.WriteFile(filepath.Join(b.dir, "flintwall-connlog"), helper, 0o755)
	} else if !slices.Contains(b.Args, "--no-firewall") {
		b.t.Fatalf("this needs flintwall-connlog in FLINTWALL_BIN, as test/lab/run-net-tests.sh builds it: %v", err)
	}
	args = append(args, "--connection-log-helper", filepath.Join(b.dir, "flintwall-connlog"), "--connection-log-user", "992:992")
	// The update flow's state goes in the box's own directory: its default, /var/lib/flintwall/update,
	// is the VM's real path, which a core makes on its first read and which then reads as a real box to
	// the update tests (A-3137). Those tests ask for the real path themselves.
	if !slices.Contains(b.Args, "--update-dir") {
		args = append(args, "--update-dir", filepath.Join(b.dir, "update"))
	}
	// The kernel's command line is the box's own file with no serial console in it, not the VM's /proc/cmdline,
	// whose boot line may name a console the VM has no device for and so raise the console-missing error alarm
	// on every box (A-3299). TestConsoleMissingAlarm asks for its own.
	if !b.shipped && !slices.Contains(b.Args, "--cmdline-file") {
		cmdline := filepath.Join(b.dir, "cmdline")
		if err := os.WriteFile(cmdline, []byte("root=test console=tty0\n"), 0o644); err != nil {
			b.t.Fatal(err)
		}
		args = append(args, "--cmdline-file", cmdline)
	}
	args = append(args, b.Args...)
	if b.Pre != "" {
		// args[0] is --uts and args[1] the daemon: the shell runs Pre, then replaces itself with the daemon.
		args = append([]string{args[0], "sh", "-c", b.Pre + ` && exec "$@"`, "sh"}, args[1:]...)
	}
	if b.NS.Name != "" {
		args = append([]string{"netns", "exec", b.NS.Name, "unshare"}, args...)
		b.cmd = exec.Command("ip", args...)
	} else {
		b.cmd = exec.Command("unshare", args...)
	}
	b.cmd.Stderr = b.stderr
	if len(b.Env) > 0 {
		b.cmd.Env = append(os.Environ(), b.Env...)
	}
	b.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := b.cmd.Start(); err != nil {
		b.t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := b.client.Get("http://box/rest/status"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	b.t.Fatalf("flintwalld didn't come up: %s", b.stderr)
}

// Kill stops the daemon with SIGKILL, as a crash would, leaving the kernel as it is.
func (b *Box) Kill() {
	if b.cmd == nil {
		return
	}
	syscall.Kill(-b.cmd.Process.Pid, syscall.SIGKILL)
	b.cmd.Wait()
	b.cmd = nil
}

// Stop stops the daemon in the ordinary way.
func (b *Box) Stop() {
	if b.cmd == nil {
		return
	}
	syscall.Kill(-b.cmd.Process.Pid, syscall.SIGTERM)
	done := make(chan struct{})
	go func() { b.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		syscall.Kill(-b.cmd.Process.Pid, syscall.SIGKILL)
		<-done
	}
	b.cmd = nil
}

// Log returns what the daemon has written so far.
func (b *Box) Log() string { return b.stderr.String() }

type obj = map[string]any

func (b *Box) do(method, path string, candidate string, body any) (int, []byte) {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			b.t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://box"+path, rd)
	if err != nil {
		b.t.Fatal(err)
	}
	if candidate != "" {
		req.Header.Set("X-Flintwall-Candidate", candidate)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v\n%s", method, path, err, b.Log())
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if method == http.MethodPost && resp.StatusCode == http.StatusAccepted {
		return b.waitJob(data)
	}
	return resp.StatusCode, data
}

// FileOf fetches the file an action with a file result answered, from the ticket it named, as the
// download route gives it.
func (b *Box) FileOf(ans obj) []byte {
	b.t.Helper()
	f, _ := ans["file"].(map[string]any)
	href, _ := f["href"].(string)
	if href == "" {
		b.t.Fatalf("the answer has no file: %v", ans)
	}
	code, data := b.do("GET", href, "", nil)
	if code != 200 {
		b.t.Fatalf("fetching %s: %d %s", href, code, data)
	}
	return data
}

// waitJob follows an action the box ran as a job (202 and the job) to its end and gives what the action
// would have answered when it ran in the request: 200 and its result, or the failure with its problems,
// so a test of an action does not change with how the action runs (A-3475).
func (b *Box) waitJob(started []byte) (int, []byte) {
	b.t.Helper()
	var s struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	if err := json.Unmarshal(started, &s); err != nil || s.Job.ID == "" {
		return http.StatusAccepted, started
	}
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		code, data := b.do("GET", "/rest/job/"+s.Job.ID, "", nil)
		var j struct {
			Job struct {
				State    string         `json:"state"`
				Result   map[string]any `json:"result"`
				Problems []any          `json:"problems"`
			} `json:"job"`
		}
		if code == 200 && json.Unmarshal(data, &j) == nil && j.Job.State != "running" {
			if j.Job.State == "done" {
				out, _ := json.Marshal(j.Job.Result)
				return 200, out
			}
			msg := j.Job.State
			if len(j.Job.Problems) > 0 {
				if m, ok := j.Job.Problems[0].(map[string]any); ok {
					msg = fmt.Sprint(m["message"])
				}
			}
			out, _ := json.Marshal(map[string]any{"status": 500, "detail": msg, "problems": j.Job.Problems})
			return 500, out
		}
		time.Sleep(100 * time.Millisecond)
	}
	b.t.Fatalf("the job %s did not end", s.Job.ID)
	return 0, nil
}

// Get reads a REST path as JSON.
func (b *Box) Get(path string) obj {
	b.t.Helper()
	code, data := b.do("GET", path, "", nil)
	if code != 200 {
		b.t.Fatalf("GET %s: %d %s", path, code, data)
	}
	var out obj
	if err := json.Unmarshal(data, &out); err != nil {
		b.t.Fatal(err)
	}
	return out
}

// Rows reads a collection.
func (b *Box) Rows(path string) []obj {
	b.t.Helper()
	var out []obj
	if rows, ok := b.Get(path)["rows"].([]any); ok {
		for _, r := range rows {
			out = append(out, r.(obj))
		}
	}
	return out
}

// Action runs an action.
func (b *Box) Action(path string, args any) obj {
	b.t.Helper()
	code, data := b.do("POST", path, "", args)
	if code != 200 {
		b.t.Fatalf("POST %s: %d %s", path, code, data)
	}
	var out obj
	json.Unmarshal(data, &out)
	return out
}

// Tx is a candidate being built.
type Tx struct {
	b  *Box
	id string
}

// familyPath is the table an address or route row belongs in. Tests written for one table of both
// families name /ip/address or /ip/route with an IPv6 value; the product has a table for each family
// (IPv4 and IPv6 in their own tables, schema 7 and 8), so the row goes to the IPv6 one. A test that
// means to check the wrong-table refusal posts through b.do directly.
func familyPath(path string, fields obj) string {
	switch path {
	case "/ip/address":
		if a, _ := fields["address"].(string); strings.Contains(a, ":") {
			return "/ipv6/address"
		}
		delete(fields, "no-dad") // IPv4 has no duplicate address detection to skip
	case "/ipv6/address":
		if a, _ := fields["address"].(string); a != "" && !strings.Contains(a, ":") {
			delete(fields, "no-dad") // IPv4 has no duplicate address detection to skip
			return "/ip/address"
		}
	case "/ip/route":
		if a, _ := fields["dst-address"].(string); strings.Contains(a, ":") {
			return "/ipv6/route"
		}
	}
	return path
}

// where is the table a row is in, for a path and selector given to Set or Del.
func (x *Tx) where(path, selector string) string { return x.b.where(path, selector) }

// where is the table a row is in, for a path and selector from Add, in any candidate of the box.
func (b *Box) where(path, selector string) string {
	b.movedMu.Lock()
	defer b.movedMu.Unlock()
	if p, ok := b.moved[selector]; ok {
		return p
	}
	return path
}

// Begin starts a candidate.
func (b *Box) Begin() *Tx {
	b.t.Helper()
	code, data := b.do("POST", "/rest/candidate", "", obj{})
	if code >= 300 {
		b.t.Fatalf("starting a candidate: %d %s", code, data)
	}
	var out struct {
		ID string `json:"id"`
	}
	json.Unmarshal(data, &out)
	return &Tx{b: b, id: out.ID}
}

// Add adds a row, and returns its id.
func (x *Tx) Add(path string, fields obj) string {
	x.b.t.Helper()
	path = familyPath(path, fields)
	code, data := x.b.do("POST", "/rest"+path, x.id, fields)
	if code != 201 {
		x.b.t.Fatalf("adding to %s: %d %s", path, code, data)
	}
	var out struct {
		ID string `json:"id"`
	}
	json.Unmarshal(data, &out)
	if strings.HasPrefix(path, "/ip/") || strings.HasPrefix(path, "/ipv6/") {
		x.b.movedMu.Lock()
		if x.b.moved == nil {
			x.b.moved = map[string]string{}
		}
		x.b.moved[out.ID] = path
		x.b.movedMu.Unlock()
	}
	return out.ID
}

// Set changes fields of a row, or of a singleton with an empty selector.
func (x *Tx) Set(path, selector string, fields obj) {
	x.b.t.Helper()
	if path == "/ip/settings" && selector == "" {
		// The global settings are one singleton for each family (schema 7): ipv6-<name> is <name> on
		// /ipv6/settings, and ipv4-<name> is <name> on /ip/settings.
		four, six := obj{}, obj{}
		for k, v := range fields {
			switch {
			case strings.HasPrefix(k, "ipv6-"):
				six[strings.TrimPrefix(k, "ipv6-")] = v
			case strings.HasPrefix(k, "ipv4-"):
				four[strings.TrimPrefix(k, "ipv4-")] = v
			default:
				four[k] = v
			}
		}
		if len(six) > 0 {
			x.Set("/ipv6/settings", "", six)
		}
		fields = four
		if len(fields) == 0 {
			return
		}
	}
	p := "/rest" + x.where(path, selector)
	if selector != "" {
		p += "/" + selector
	}
	code, data := x.b.do("PATCH", p, x.id, fields)
	if code >= 300 {
		x.b.t.Fatalf("setting %s: %d %s", p, code, data)
	}
}

// Del removes a row.
func (x *Tx) Del(path, selector string) {
	x.b.t.Helper()
	code, data := x.b.do("DELETE", "/rest"+x.where(path, selector)+"/"+selector, x.id, nil)
	if code >= 300 {
		x.b.t.Fatalf("removing %s %s: %d %s", path, selector, code, data)
	}
}

// Report is what a commit returned, enough of it to check.
type Report struct {
	Status   string `json:"status"`
	Rev      int    `json:"rev"`
	Problems []struct {
		Severity string `json:"severity"`
		Code     string `json:"code"`
		Field    string `json:"field"`
		Rule     string `json:"rule"`
		Message  string `json:"message"`
	} `json:"problems"`
	Plan []struct {
		Subsystem string `json:"subsystem"`
		Kind      string `json:"kind"`
		Object    string `json:"object"`
		Detail    string `json:"detail"`
		Impact    string `json:"impact"`
		Because   string `json:"because"`
	} `json:"plan"`
	Drift []struct {
		Subsystem string `json:"subsystem"`
		Object    string `json:"object"`
		Field     string `json:"field"`
		Want      string `json:"want"`
		Got       string `json:"got"`
	} `json:"drift"`
	Failed *struct {
		Step      string `json:"step"`
		Subsystem string `json:"subsystem"`
		Error     string `json:"error"`
	} `json:"failed"`
	raw string
}

// Touches reports whether the plan has an op in a subsystem.
func (r *Report) Touches(subsystem string) bool {
	for _, p := range r.Plan {
		if p.Subsystem == subsystem {
			return true
		}
	}
	return false
}

func (r *Report) String() string { return r.raw }

// CommitRaw commits, and returns the report whatever it says. A commit that changes how
// management is reached needs a confirm (A-128), which these tests aren't about: such a commit is
// made again with one, and confirmed at once, so the next commit isn't held up by it.
func (x *Tx) CommitRaw(ack ...string) *Report {
	x.b.t.Helper()
	r := x.commitBody(ack, "")
	if r.Status == "refused" && strings.Contains(r.raw, "E-CONFIRM-1") {
		x.b.t.Logf("the commit changes how management is reached (A-128): %s; committing again with a confirm", firstLine(r.raw))
		r = x.commitBody(ack, "10m")
		if r.Status == "applied" {
			// A confirm that fails would leave a 10 minute revert timer to fire in a later test.
			if code, data := x.b.do("POST", "/rest/commit/confirm", "", obj{}); code != 200 {
				x.b.t.Fatalf("confirming the commit: HTTP %d: %s", code, data)
			}
		}
	}
	return r
}

func (x *Tx) commitBody(ack []string, confirm string) *Report {
	x.b.t.Helper()
	body := obj{"message": "test"}
	if len(ack) > 0 {
		body["acknowledge"] = ack
	}
	if confirm != "" {
		body["confirm"] = confirm
	}
	_, data := x.b.do("POST", "/rest/commit", x.id, body)
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		x.b.t.Fatalf("commit: %v\n%s", err, data)
	}
	r.raw = string(data)
	return &r
}

// Commit commits, acknowledging any warning, and fails the test unless it applied.
func (x *Tx) Commit() *Report {
	x.b.t.Helper()
	r := x.CommitRaw()
	if r.Status == "needs-ack" {
		var ack []string
		for _, p := range r.Problems {
			ack = append(ack, p.Code)
		}
		r = x.CommitRaw(ack...)
	}
	if r.Status != "applied" && r.Status != "no-change" {
		x.b.t.Fatalf("commit: %s\n%s\n%s", r.Status, r.raw, x.b.Log())
	}
	return r
}

// commitAcked commits, accepting any warning, and returns the report whatever it says. A test that a
// commit is refused needs this: stopping to ask about a warning isn't a refusal.
func (x *Tx) commitAcked() *Report {
	x.b.t.Helper()
	r := x.CommitRaw()
	if r.Status == "needs-ack" {
		var ack []string
		for _, p := range r.Problems {
			ack = append(ack, p.Code)
		}
		r = x.CommitRaw(ack...)
	}
	return r
}

// One commits a single row addition.
func (b *Box) One(path string, fields obj) (string, *Report) {
	b.t.Helper()
	x := b.Begin()
	id := x.Add(path, fields)
	return id, x.Commit()
}

// Status reads a row's live status.
func (b *Box) Status(path, selector string) obj {
	b.t.Helper()
	if selector == "" {
		return b.Get("/rest" + path + "/status")
	}
	return b.Get("/rest" + b.where(path, selector) + "/" + selector + "/status")
}

// Eventually waits for a condition. It says how long it took, so a slow one shows.
func eventually(t testing.TB, d time.Duration, what string, f func() bool) {
	t.Helper()
	start := time.Now()
	for time.Since(start) < d {
		if f() {
			t.Logf("%s: after %s", what, time.Since(start).Round(10*time.Millisecond))
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("%s: not within %s", what, d)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func num(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

func (b *Box) alarms() []string {
	b.t.Helper()
	code, data := b.do("GET", "/rest/alarm", "", nil)
	if code != 200 {
		b.t.Fatalf("alarm: %d %s", code, data)
	}
	var out struct {
		Alarms []struct {
			Kind string `json:"kind"`
		} `json:"alarms"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		var plain []struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(data, &plain) == nil {
			var kinds []string
			for _, a := range plain {
				kinds = append(kinds, a.Kind)
			}
			return kinds
		}
		b.t.Fatal(err)
	}
	var kinds []string
	for _, a := range out.Alarms {
		kinds = append(kinds, a.Kind)
	}
	return kinds
}

// moveNIC moves one of the VM's real NICs into this box's namespace under a new name, and
// puts it back when the test ends. A veth has a kind, so only a real NIC is an Ethernet port.
func (b *Box) moveNIC(root, name string) {
	b.t.Helper()
	run(b.t, "ip", "link", "set", root, "netns", b.NS.Name)
	b.NS.IP("link", "set", root, "name", name)
	ns := b.NS
	b.t.Cleanup(func() {
		for _, n := range []string{name, name + "9"} {
			if out, err := try("ip", "netns", "exec", ns.Name, "ip", "-j", "link", "show", n); err == nil && out != "" {
				exec.Command("ip", "netns", "exec", ns.Name, "ip", "link", "set", n, "down").Run()
				exec.Command("ip", "netns", "exec", ns.Name, "ip", "link", "set", n, "name", root).Run()
				exec.Command("ip", "netns", "exec", ns.Name, "ip", "link", "set", root, "netns", "1").Run()
			}
		}
	})
}

// revisions counts commits, as the history reports them.
func (b *Box) revisions() int {
	b.t.Helper()
	list, _ := b.Get("/rest/history")["commits"].([]any)
	if len(list) == 0 {
		b.t.Fatal("no history at all, so a count of it proves nothing")
	}
	return len(list)
}

// onDisk reports whether any file in the daemon's state holds some text, and logs each one that does,
// so a failure says where to look.
func (b *Box) onDisk(text string) bool {
	found := false
	filepath.Walk(filepath.Join(b.dir, "root"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if c, err := os.ReadFile(p); err == nil && strings.Contains(string(c), text) {
				found = true
				b.t.Logf("%q is in %s", text, p)
			}
		}
		return nil
	})
	return found
}

// clearDeadDhcpcdFiles removes the pid files and sockets in /run/dhcpcd that a killed dhcpcd left,
// which a namespace's teardown does to every process in it. The core leaves a running dhcpcd alone
// on purpose, so only the tests' teardown kills it, and only the files of a dhcpcd that is gone go.
func clearDeadDhcpcdFiles() {
	for _, f := range staleDhcpcdFiles("/run/dhcpcd") {
		name := strings.Fields(f)[0]
		base := strings.TrimSuffix(strings.TrimSuffix(name, ".pid"), ".sock")
		os.Remove(filepath.Join("/run/dhcpcd", base+".pid"))
		os.Remove(filepath.Join("/run/dhcpcd", base+".sock"))
	}
}

// needRoot stops a test that does something only root may, such as a raw socket, a mount or a write to
// /proc/sys, before it does it. Like prereq it fails where the lab says it is one.
func needRoot(t testing.TB, why string) {
	t.Helper()
	if os.Geteuid() != 0 {
		if testenv.Strict() {
			t.Fatalf("FLINTWALL_TEST_PRIVILEGED=1, but this needs root: %s", why)
		}
		prereq(t, "needs root: %s", why)
	}
}
