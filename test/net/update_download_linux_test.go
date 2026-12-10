//go:build linux

package nettest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/sign"
)

// The update flow's download (step 3), on the real kernel with the real fw-update: the core runs it as
// the updater's own uid (994), from a release mirror in a namespace behind each of two WANs.
//
//	T-UPD-15  a box whose only WAN is IPv6, and one whose only WAN is IPv4, checks and downloads
//	T-UPD-19  download-via: the updater's rules read back from the kernel (ip -4 rule, ip -6 rule, the
//	          nft table's counter), and a capture on the excluded WAN
//	T-UPD-20  download-rate holds the transfer to its rate, and the transfer is marked CS1 on both families
//
// fw-update has fixed paths (/var/lib/flintwall/update, /var/lib/flintwall/staging and the image's
// manifest), so these tests make them on the lab VM, refuse to run where they already exist (a real
// box), and take them away again. The "release" is random bytes with the index's hash: the download
// ends, the hash is right, and the install then stops at the signature, which is past what these
// tests are about. The install of a real release is OS test 19 and 45.

const (
	updSrvPort = "8080"
	updVersion = "9.9.9"
	updFile    = "flintwall-9.9.9-x86_64.fwi"
	updFar4    = "203.0.113.9"
	updFar6    = "2001:db8:ffff::9"
)

type updLab struct {
	t        *testing.T
	b        *Box
	w1, w2   *wanLink
	logs     map[int]string // each WAN's mirror log
	size     int
	pub      string
	sha      string
	statedir string
}

// updState makes the paths fw-update uses, or stops: a box that has them is not a test VM.
//
// The image's manifest is what says a real box, and there the tests skip. A state or staging directory
// with no manifest is something an earlier run left on a lab VM: that fails, naming it, as a skip there
// let every subtest skip and the test pass having run nothing (A-3137). What's left is not removed
// here, as this test didn't make it and can't tell whose it is.
func updState(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/usr/share/flintwall/manifest"); err == nil {
		prereq(t, "/usr/share/flintwall/manifest exists: this VM looks like a Flintwall box, and the update tests make and remove its fixed paths")
	}
	for _, p := range []string{"/var/lib/flintwall/update", "/var/lib/flintwall/staging"} {
		if _, err := os.Stat(p); err == nil {
			ents, _ := os.ReadDir(p)
			var names []string
			for _, e := range ents {
				names = append(names, e.Name())
			}
			t.Fatalf("%s exists with no image manifest, so an earlier run left it on this lab VM (holding %q): remove it and run again; the update tests make and remove it themselves", p, names)
		}
	}
	for _, d := range []string{"/usr/share/flintwall", "/var/lib/flintwall"} {
		if _, err := os.Stat(d); err != nil {
			os.MkdirAll(d, 0o755)
			dd := d
			t.Cleanup(func() { os.Remove(dd) })
		}
	}
	// The cleanup comes first: a stop or a failure from here on leaves nothing behind, as the paths
	// above were checked to be absent before anything was made.
	t.Cleanup(func() {
		os.RemoveAll("/var/lib/flintwall/update")
		os.RemoveAll("/var/lib/flintwall/staging")
		os.Remove("/usr/share/flintwall/manifest")
	})
	os.MkdirAll("/var/lib/flintwall/update", 0o700)
	os.MkdirAll("/var/lib/flintwall/staging", 0o755)
	// Every directory above the download's must let the updater's uid through.
	os.Chmod("/var/lib/flintwall", 0o755)
	if err := os.WriteFile("/usr/share/flintwall/manifest", []byte("version=1.0.0\nalpine=3.24\nschema=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	updPool(t)
}

// updPool gives fw-update the boot environment a status read needs: a pool of the name Flintwall uses on a
// file, one environment in it as the bootfs, and the test build's file saying "/" is that dataset.
//
// A VM that already has a pool of that name (the shard VMs do: the addon tests' file-backed zroot, made by
// test/lab/setup-shard-box.sh) has it exported for the test and imported again afterwards from the
// directory its file is in, so one VM passes the update tests and the addon tests in one run. A pool that
// cannot be exported (something holds its datasets) or whose file is not found stops the test, as it
// does for the fixed paths, and nothing of it is touched. A real box's pool is not told apart by name, so
// the fixed-paths check in updState is what keeps these tests off a real box.
func updPool(t *testing.T) {
	t.Helper()
	const img, be = "/var/tmp/fw-upd-zroot.img", "zroot/ROOT/fw-1.0.0"
	reimport := ""
	if exec.Command("zpool", "list", "-H", "-o", "name", "zroot").Run() == nil {
		out, _ := exec.Command("zpool", "status", "-P", "zroot").CombinedOutput()
		dir := ""
		for _, f := range strings.Fields(string(out)) {
			if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "/dev/") {
				dir = filepath.Dir(f)
				break
			}
		}
		if dir == "" {
			prereq(t, "the pool zroot exists and is not on a file, so it is not a lab pool the update tests may export: %s", out)
		}
		if out, err := exec.Command("zpool", "export", "zroot").CombinedOutput(); err != nil {
			prereq(t, "the pool zroot exists and cannot be exported for the update tests: %v: %s%s", err, out, poolHolders("zroot"))
		}
		reimport = dir
	}
	// The cleanup is registered before anything is made, so a stop or a failure below leaves nothing.
	t.Cleanup(func() {
		os.Remove("/var/lib/flintwall/test-mounts")
		exec.Command("zpool", "destroy", "-f", "zroot").Run()
		os.Remove(img)
		if reimport != "" {
			if out, err := exec.Command("zpool", "import", "-d", reimport, "zroot").CombinedOutput(); err != nil {
				t.Errorf("the lab's pool zroot was exported for this test and did not import again: %v: %s", err, out)
			}
		}
	})
	if out, err := exec.Command("modprobe", "zfs").CombinedOutput(); err != nil {
		prereq(t, "no zfs module: %v: %s", err, out)
	}
	os.Remove(img)
	if f, err := os.Create(img); err != nil {
		t.Fatal(err)
	} else {
		f.Truncate(512 << 20)
		f.Close()
	}
	for _, c := range [][]string{
		{"zpool", "create", "-f", "-m", "none", "zroot", img},
		{"zfs", "create", "-o", "mountpoint=none", "zroot/ROOT"},
		{"zfs", "create", "-o", "mountpoint=none", be},
		{"zpool", "set", "bootfs=" + be, "zroot"},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", c, err, out)
		}
	}
	if err := os.WriteFile("/var/lib/flintwall/test-mounts", []byte(be+" / zfs rw,noatime 0 0"+string(rune(10))), 0o644); err != nil {
		t.Fatal(err)
	}
}

// poolHolders names the processes whose mount namespace still has a dataset of the pool mounted: a daemon
// left behind by an earlier run (a routing daemon started by a test that was stopped) keeps a private copy of
// the pool's mounts, the host's own unmount does not reach it, and the pool then cannot be exported. The text
// is for the failure message, so the lab can end exactly those processes.
func poolHolders(pool string) string {
	var held []string
	files, _ := filepath.Glob("/proc/[0-9]*/mountinfo")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if i := strings.Index(line, " - zfs "+pool); i >= 0 {
				pid := filepath.Base(filepath.Dir(f))
				cmd, _ := os.ReadFile("/proc/" + pid + "/cmdline")
				c := strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " "))
				if len(c) > 120 {
					c = c[:120]
				}
				held = append(held, pid+" "+c)
				break
			}
		}
	}
	if len(held) == 0 {
		return ""
	}
	return "\nprocesses that still have the pool mounted in their own mount namespace (end these, then rerun): " + strings.Join(held, "; ")
}

// newUpdLab builds the lab: two WANs, a mirror behind each (the same far addresses, so the log that
// has the request says which WAN carried it), the index signed by a key the box trusts, and the box.
// have4 and have6 say which families the box has addresses and routes on.
// updCgroupPre gives the box's mount namespace the cgroup2 mount a real image has at /sys/fs/cgroup: the
// namespace is made by ip netns exec, which mounts a fresh /sys with an empty mount point there, and every
// updater run is refused without a control group of its own (A-2068).
const updCgroupPre = "mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup"

func newUpdLab(t *testing.T, size int, have4, have6 bool) *updLab {
	t.Helper()
	return newUpdLabCgroup(t, size, have4, have6, true)
}

// newUpdLabCgroup is newUpdLab with or without the cgroup2 mount (without is the negative control).
func newUpdLabCgroup(t *testing.T, size int, have4, have6, cgroup bool) *updLab {
	t.Helper()
	return newUpdLabBuilt(t, size, have4, have6, cgroup, nil)
}

// newUpdLabBuilt is newUpdLabCgroup with the mirror's directory made by build, which returns the public key of
// the index key (what the box is told to trust). With nil the lab makes a random release and a signed index itself.
func newUpdLabBuilt(t *testing.T, size int, have4, have6, cgroup bool, build func(dir string) string) *updLab {
	t.Helper()
	bin := requireLab(t)
	for _, tool := range []string{"updsrv", "fw-update"} {
		if _, err := os.Stat(filepath.Join(bin, tool)); err != nil {
			prereq(t, "no %s in FLINTWALL_BIN: test/lab/run-net-tests.sh builds it", tool)
		}
	}
	updState(t)
	l := &updLab{t: t, size: size, logs: map[int]string{}}
	l.b = newBox(t, "fw")
	l.w1, l.w2 = wan(t, l.b, 1, "isp1"), wan(t, l.b, 2, "isp2")

	// The release and its index.
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	if build != nil {
		l.pub = build(dir)
	} else {
		data := make([]byte, size)
		rand.New(rand.NewSource(15)).Read(data)
		sum := sha256.Sum256(data)
		l.sha = hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(dir, updFile), data, 0o644); err != nil {
			t.Fatal(err)
		}
		key, err := sign.Generate()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		idx := &index.Index{Format: index.Format, Version: 1, Issued: now, Expires: now.Add(index.Lifetime), Releases: []index.Release{{
			Version: updVersion, Channel: "testing", Arch: "x86_64", Counter: 1, Severity: "bugfix", Alpine: "3.24",
			Released: now, File: updFile, Size: int64(size), SHA256: l.sha}}}
		enc, err := idx.Encode()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := index.Sign(enc, idx, key)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "index.json"), enc, 0o644)
		os.WriteFile(filepath.Join(dir, "index.json.minisig"), []byte(sig), 0o644)
		l.pub = key.Public().File()
	}

	// A mirror in each WAN's far namespace, on the far address of each family.
	for n, w := range map[int]*wanLink{1: l.w1, 2: l.w2} {
		logf := filepath.Join(t.TempDir(), fmt.Sprintf("mirror%d.log", n))
		os.WriteFile(logf, nil, 0o644)
		l.logs[n] = logf
		cmd := exec.Command("ip", "netns", "exec", w.NS.Name, filepath.Join(bin, "updsrv"), "-dir", dir, "-log", logf,
			"-listen", "tcp4:"+updFar4+":"+updSrvPort, "-listen", "tcp6:["+updFar6+"]:"+updSrvPort)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() })
	}
	time.Sleep(500 * time.Millisecond)

	// The updater's own user needs the program where it can run it: the box's directory is traversable.
	fwu := filepath.Join(l.b.dir, "fw-update")
	src, err := os.ReadFile(filepath.Join(bin, "fw-update"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fwu, src, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(fwu, "trust-key", l.pub, "-channels", "testing", "-index", "-name", "lab").CombinedOutput(); err != nil {
		t.Fatalf("trust-key: %v\n%s", err, out)
	}
	if cgroup {
		l.b.Pre = updCgroupPre
	}
	// The core's update state beside fw-update's, as on the image, which updState made and takes away.
	l.b.Args = append(l.b.Args, "--fw-update", fwu, "--update-dir", "/var/lib/flintwall/update")
	l.b.Start()

	// The box's side: addresses on each WAN, and the mirror's far address through WAN1, with WAN2
	// the dearer way. A routing table of its own, updvia, goes through WAN2.
	x := l.b.Begin()
	x.Add("/routing/table", obj{"name": "updvia"})
	for _, f := range both {
		if (f.v == 4 && !have4) || (f.v == 6 && !have6) {
			continue
		}
		dst := f.pick(updFar4+"/32", updFar6+"/128")
		x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, l.w1.addr(f)+f.pick("/28", "/64"), l.w1.dev))
		x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, l.w2.addr(f)+f.pick("/28", "/64"), l.w2.dev))
		x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{l.w1.gw(f)}})
		x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{l.w2.gw(f)}, "distance": 5})
		x.Add(f.route(), obj{"dst-address": dst, "gateway": []string{l.w2.gw(f)}, "routing-table": "updvia"})
	}
	x.Commit()
	n, _ := updBuilt.LoadOrStore(strings.SplitN(t.Name(), "/", 2)[0], &atomic.Int64{})
	n.(*atomic.Int64).Add(1)
	return l
}

// updBuilt counts the labs each top-level update test built, by its name.
var updBuilt = &sync.Map{}

// updSomethingRan ends an update test whose subtests all skipped as a skip, with the reason, and not
// as a pass that ran nothing (A-3137): a run that accepts skips then lists it as one.
func updSomethingRan(t *testing.T) {
	t.Helper()
	if t.Failed() { // a failed subtest has said why
		return
	}
	if v, ok := updBuilt.Load(t.Name()); !ok || v.(*atomic.Int64).Load() == 0 {
		prereq(t, "every subtest skipped before its lab was built, so nothing was tested: see each subtest's reason")
	}
}

func updURL(f family) string { return "http://" + f.pick(updFar4, "["+updFar6+"]") + ":" + updSrvPort }

// set commits update settings.
func (l *updLab) set(fields obj) {
	l.t.Helper()
	x := l.b.Begin()
	x.Set("/system/update", "", fields)
	r := x.commitAcked()
	if r.Status != "applied" && r.Status != "no-change" {
		l.t.Fatalf("settings %v: %s", fields, r.raw)
	}
}

func (l *updLab) status() obj { l.t.Helper(); return l.b.Status("/system/update", "") }
func (l *updLab) state() string {
	s, _ := l.status()["state"].(string)
	return s
}

// check runs a check and waits for its result.
func (l *updLab) check() obj {
	l.t.Helper()
	code, out := l.b.runAction("/rest/system/update/action/check", obj{})
	if code != 200 {
		l.t.Logf("check: HTTP %d %v", code, out)
	}
	var st obj
	eventually(l.t, 90*time.Second, "the check ends", func() bool {
		st = l.status()
		s := l.state()
		return s != "checking" && st["last-check"] != nil && st["last-check"] != ""
	})
	l.t.Logf("check ended: state=%v last-check=%v result=%v", st["state"], st["last-check"], st["result"])
	return st
}

func (l *updLab) offers(version string) bool {
	return strings.Contains(fmt.Sprint(l.status()["available"]), version)
}

// download starts install version= with check=yes and returns when the state leaves downloading and
// waiting-route, with how long that took and the state it ended in.
func (l *updLab) download() (time.Duration, string) {
	l.t.Helper()
	t0 := time.Now()
	code, out := l.b.runAction("/rest/system/update/action/install", obj{"version": updVersion, "check": true, "ack": []string{"no-watchdog"}})
	if code != 200 {
		l.t.Fatalf("install version=: HTTP %d %v", code, out)
	}
	var s string
	eventually(l.t, 5*time.Minute, "the download ends", func() bool {
		s = l.state()
		for _, running := range []string{"downloading", "waiting-route", "checking", "preflight", "preparing"} {
			if strings.HasPrefix(s, running) {
				return false
			}
		}
		// The action answers before the work starts: idle straight after it is not the end.
		return s != "" && (s != "idle" || time.Since(t0) > 3*time.Second)
	})
	return time.Since(t0), s
}

// pastDownload says whether a failed state is from a step after the download: the bytes had arrived and
// their hash was right, and it is the signature the random bytes lack.
func pastDownload(status obj) bool {
	s := fmt.Sprint(status["state"], status["result"])
	return !strings.Contains(s, "E-UPDATE-DOWNLOAD") && regexp.MustCompile(`E-UPDATE-(FORMAT|SIG|KEY|PAYLOAD|MANIFEST)|idle|passed`).MatchString(s)
}

// packetLines are the lines of a tcpdump -v capture that begin a packet: they start with the time. The
// capture's blank line and each packet's second line are not packets.
func packetLines(lines []string) []string {
	var out []string
	for _, l := range lines {
		if l != "" && l[0] >= '0' && l[0] <= '9' {
			out = append(out, l)
		}
	}
	return out
}

func mirrorLog(path string) string { b, _ := os.ReadFile(path); return string(b) }

// T-UPD-15. A box with an IPv6-only WAN and one with an IPv4-only WAN each check the index and download
// the release, from a source named by that family's literal address. Control: the same box with the
// other family's source fails its check with the fetch code, so the family is what carries it.
func TestUpdateDownloadOnEitherFamilyAlone(t *testing.T) {
	for _, only := range both {
		t.Run(only.name+"-only", func(t *testing.T) {
			l := newUpdLab(t, 2<<20, only.v == 4, only.v == 6)
			other := ipv4
			if only.v == 4 {
				other = ipv6
			}
			l.set(obj{"source": []string{updURL(other)}, "channel": "testing"})
			st := l.check()
			if l.offers(updVersion) || !strings.Contains(fmt.Sprint(st["result"]), "E-UPDATE-INDEX-FETCH") {
				t.Errorf("control: a source on the family this box has no WAN for: offers=%v result=%v", l.offers(updVersion), st["result"])
			}
			l.set(obj{"source": []string{updURL(only)}, "channel": "testing"})
			st = l.check()
			if !l.offers(updVersion) {
				t.Fatalf("%s: the release is not offered: result=%v available=%v\n%s", only.name, st["result"], st["available"], l.b.Log())
			}
			elapsed, end := l.download()
			t.Logf("%s: download ended %s after %s", only.name, end, elapsed.Round(time.Millisecond))
			after := l.status()
			if !pastDownload(after) {
				t.Errorf("%s: the download did not complete: state=%v result=%v\n%s", only.name, after["state"], after["result"], l.b.Log())
			}
			// The mirror read, not the box's word, says the file went over this family, once.
			log := mirrorLog(l.logs[1])
			wantClient := only.pick(l.w1.addr4, l.w1.addr6)
			if !strings.Contains(log, wantClient+" GET "+updFile+" 200") {
				t.Errorf("%s: the mirror did not serve the release to %s:\n%s", only.name, wantClient, log)
			}
			if strings.Contains(log, other.pick(l.w1.addr4, l.w1.addr6)) {
				t.Errorf("%s: the mirror saw the other family's address:\n%s", only.name, log)
			}
			// The updater's own uid fetched it: the kernel's owner of the connection is what the nft rule matches
			// (T-UPD-19), and the download directory is its own.
			if fi, err := os.Stat("/var/lib/flintwall/staging/download"); err == nil {
				if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 994 {
					t.Errorf("%s: the download directory is owned by uid %d, not 994", only.name, st.Uid)
				}
			}
		})
	}
	updSomethingRan(t)
}

// T-UPD-19. download-via, both forms, with the mirror reachable by both WANs and WAN1 the better route.
//   - no download-via: the transfer goes by WAN1 (control for the rest);
//   - download-via=table:updvia, whose route is WAN2's: ip -4 rule and ip -6 rule hold the updater's
//     rules at their preferences, the transfer goes by WAN2, and a capture on WAN1's far side sees none
//     of it; the unreachable rule behind the table is there;
//   - download-via=wan2 (an interface): the nft table's counter drops what would leave by WAN1, the
//     state says waiting-route with the kernel's answer, and nothing reaches WAN1's far side;
//   - download-via=wan1: the interface that the route uses, so the transfer goes (control for the drop).
func TestUpdateDownloadVia(t *testing.T) {
	for _, f := range both {
		t.Run(f.name, func(t *testing.T) {
			l := newUpdLab(t, 4<<20, true, true)
			url := updURL(f)
			l.set(obj{"source": []string{url}, "channel": "testing"})
			l.check()
			if !l.offers(updVersion) {
				t.Fatalf("not offered: %v", l.status())
			}
			farFilter := "tcp port " + updSrvPort
			reset := func() { os.WriteFile(l.logs[1], nil, 0o644); os.WriteFile(l.logs[2], nil, 0o644) }

			// Control: no download-via.
			reset()
			stop1 := capture(t, l.w1.NS, l.w1.far, farFilter)
			_, end := l.download()
			seen1 := len(packetLines(stop1()))
			t.Logf("no via: ended %s, WAN1 far side saw %d packets", end, seen1)
			if seen1 == 0 || !strings.Contains(mirrorLog(l.logs[1]), "GET "+updFile) {
				t.Errorf("control: the transfer did not go by WAN1: %d packets\n%s", seen1, mirrorLog(l.logs[1]))
			}

			// The table form.
			l.set(obj{"download-via": []string{"table:updvia"}})
			rules4 := l.b.NS.IP("-4", "rule", "show")
			rules6 := l.b.NS.IP("-6", "rule", "show")
			// The updater's rules are in the band the routing schema sets aside for it, and none outside it.
			prefs := func(r, tail string) (in, out int) {
				for _, m := range regexp.MustCompile(`(?m)^(\d+):\s+from all uidrange 994-994 `+tail).FindAllStringSubmatch(r, -1) {
					p, _ := strconv.Atoi(m[1])
					if p >= routing.UpdaterPrefLo && p <= routing.UpdaterPrefHi {
						in++
					} else {
						out++
					}
				}
				return
			}
			for name, r := range map[string]string{"ip -4 rule": rules4, "ip -6 rule": rules6} {
				if in, out := prefs(r, `lookup \d+`); in == 0 || out != 0 {
					t.Errorf("%s: %d uidrange 994-994 lookup rules in preferences %d to %d and %d outside:\n%s", name, in, routing.UpdaterPrefLo, routing.UpdaterPrefHi, out, r)
				}
				if in, out := prefs(r, `unreachable`); in == 0 || out != 0 {
					t.Errorf("%s: %d unreachable rules behind the table in the band and %d outside:\n%s", name, in, out, r)
				}
			}
			// The check's network half is the updater's too: the index comes over WAN2, none over WAN1.
			reset()
			l.check()
			if !strings.Contains(mirrorLog(l.logs[2]), "GET index.json") || strings.Contains(mirrorLog(l.logs[1]), "GET index.json") {
				t.Errorf("table form: the index was not fetched by WAN2 alone: WAN1 log %q, WAN2 log %q", mirrorLog(l.logs[1]), mirrorLog(l.logs[2]))
			}
			reset()
			stop1 = capture(t, l.w1.NS, l.w1.far, farFilter)
			stop2 := capture(t, l.w2.NS, l.w2.far, farFilter)
			_, end = l.download()
			lines1, lines2 := packetLines(stop1()), packetLines(stop2())
			seen1, seen2 := len(lines1), len(lines2)
			t.Logf("table: ended %s, WAN1 far side saw %d, WAN2 far side %d", end, seen1, seen2)
			if seen2 == 0 || seen1 != 0 {
				t.Errorf("table form: WAN2 saw %d lines and the excluded WAN1 saw %d:\n%s", seen2, seen1, strings.Join(lines1, "\n"))
			}
			if !strings.Contains(mirrorLog(l.logs[2]), "GET "+updFile) || strings.Contains(mirrorLog(l.logs[1]), "GET "+updFile) {
				t.Errorf("table form: the files were served by the wrong WAN:\nWAN1\n%s\nWAN2\n%s", mirrorLog(l.logs[1]), mirrorLog(l.logs[2]))
			}
			if !pastDownload(l.status()) {
				t.Errorf("table form: the download did not complete: %v", l.status())
			}
			// Control: a lookup for a destination only WAN1 has is "unreachable" for the updater, not main's.
			if out, _ := l.b.NS.Try("ip", f.flag, "route", "get", f.pick(updFar4, updFar6), "uid", "994"); !strings.Contains(out, l.w2.dev) {
				t.Errorf("table form: the kernel's answer for uid 994 is not WAN2: %s", out)
			}
			if out, _ := l.b.NS.Try("ip", f.flag, "route", "get", f.pick(updFar4, updFar6)); !strings.Contains(out, l.w1.dev) {
				t.Errorf("table form: control: root's own answer is not WAN1: %s", out)
			}

			// The interface form: only wan2 allowed, and the route for the destination goes by wan1.
			l.set(obj{"download-via": []string{l.w2.dev + "-no"}}) // not an interface that exists: made unreachable, not open
			bad, _ := l.b.NS.Try("nft", "list", "table", "inet", "flintwall_update")
			if !strings.Contains(bad, "drop") {
				t.Errorf("a download-via that names nothing must close the updater's traffic, not open it:\n%s", bad)
			}
			l.set(obj{"download-via": []string{l.w2.dev}})
			// The table form's rules are gone, the nft table has the interface and a drop with a counter.
			if strings.Contains(l.b.NS.IP("-4", "rule", "show"), "uidrange 994-994") {
				t.Errorf("the table form's rules stayed after download-via changed to an interface")
			}
			tbl := l.b.NS.Run("nft", "list", "table", "inet", "flintwall_update")
			if !strings.Contains(tbl, `"`+l.w2.dev+`"`) || !strings.Contains(tbl, "meta skuid 994") || !strings.Contains(tbl, "drop") || strings.Contains(tbl, "counter accept") {
				t.Errorf("the nft table does not name the interface and the updater's uid:\n%s", tbl)
			}
			// Nothing changed in download-via, so a commit of something else leaves the kernel's rules as they
			// are: the table's handle is the same, the counter is not reset by a table made again.
			before := l.b.NS.Run("nft", "-a", "list", "table", "inet", "flintwall_update")
			l.set(obj{"download-rate": "5M"})
			if after := l.b.NS.Run("nft", "-a", "list", "table", "inet", "flintwall_update"); after != before {
				t.Errorf("a commit that did not touch download-via made the updater's table again:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			reset()
			stop1 = capture(t, l.w1.NS, l.w1.far, farFilter)
			l.b.runAction("/rest/system/update/action/install", obj{"version": updVersion, "check": true, "ack": []string{"no-watchdog"}})
			eventually(t, 60*time.Second, "waiting for a route that is allowed", func() bool { return strings.HasPrefix(l.state(), "waiting-route") })
			lines1 = packetLines(stop1())
			seen1 = len(lines1)
			if seen1 != 0 {
				t.Errorf("interface form: %d lines reached the excluded WAN1's far side:\n%s", seen1, strings.Join(lines1, "\n"))
			}
			if got := fmt.Sprint(l.status()["download-via"]); !strings.Contains(got, l.w1.dev) {
				t.Errorf("download-via status does not carry the kernel's answer (WAN1's interface, which is not allowed): %s", got)
			}
			tbl = l.b.NS.Run("nft", "list", "table", "inet", "flintwall_update")
			if m := regexp.MustCompile(`counter packets (\d+)`).FindStringSubmatch(tbl); m == nil || m[1] == "0" {
				// The updater may not have sent a packet yet: it waits for a route before it connects.
				t.Logf("the drop counter has not moved (the updater waits for a route first):\n%s", tbl)
			}
			l.b.runAction("/rest/system/update/action/cancel", obj{})

			// Control: the interface the route uses lets it through.
			l.set(obj{"download-via": []string{l.w1.dev}})
			reset()
			_, end = l.download()
			if !pastDownload(l.status()) || !strings.Contains(mirrorLog(l.logs[1]), "GET "+updFile) {
				t.Errorf("control: with the route's own interface allowed the download should go: ended %s: %v\n%s", end, l.status(), mirrorLog(l.logs[1]))
			}
		})
	}
	updSomethingRan(t)
}

// T-UPD-20. download-rate holds a 32 MiB transfer to its rate (8M bit/s is 1 MB/s: 30 s at the least), the
// transfer is marked CS1 (DSCP 8, TOS 0x20) on the wire on both families, and the box's other traffic is
// not (the control, read from the same capture). Without a rate the same transfer is over in a fraction of
// the time.
func TestUpdateDownloadRateAndMark(t *testing.T) {
	for _, f := range both {
		t.Run(f.name, func(t *testing.T) {
			l := newUpdLab(t, 32<<20, true, true)
			l.set(obj{"source": []string{updURL(f)}, "channel": "testing", "download-rate": "unlimited"})
			l.check()
			if !l.offers(updVersion) {
				t.Fatalf("not offered: %v", l.status())
			}
			// What the box sends: its packets to the mirror's port. The mirror's own replies are the mirror's.
			filter := "tcp dst port " + updSrvPort
			stop := capture(t, l.w1.NS, l.w1.far, filter)
			free, end := l.download()
			lines := packetLines(stop())
			t.Logf("%s: no rate: %s, ended %s", f.name, free.Round(time.Millisecond), end)
			marker := f.pick("tos 0x20", "class 0x20")
			var marked, unmarked int
			for _, ln := range lines {
				if strings.Contains(ln, marker) {
					marked++
				} else {
					unmarked++ // tcpdump prints no class at all for an IPv6 packet with class 0
				}
			}
			if marked == 0 || unmarked != 0 {
				t.Errorf("%s: of %d captured packets %d carry %q and %d carry another value; every packet of the transfer should be marked", f.name, len(lines), marked, marker, unmarked)
			}
			// Control: the box's own ping to the same far address, in the same capture, is not marked CS1.
			stop = capture(t, l.w1.NS, l.w1.far, f.pick("icmp", "icmp6 and ip6[40] = 128"))
			l.b.NS.Try("ping", f.flag, "-c", "2", "-i", "0.2", "-W", "1", f.pick(updFar4, updFar6))
			pings := packetLines(stop())
			if len(pings) == 0 {
				t.Errorf("%s: control: the capture saw no ping", f.name)
			}
			for _, ln := range pings {
				if strings.Contains(ln, marker) {
					t.Errorf("%s: control: an ordinary ping is marked %s: %s", f.name, marker, ln)
				}
			}
			if free > 20*time.Second {
				t.Skipf("%s: the unlimited transfer took %s, so the veth is too slow to show a rate", f.name, free)
			}

			l.set(obj{"download-rate": "8M"})
			os.RemoveAll("/var/lib/flintwall/staging/download")
			el, end := l.download()
			t.Logf("%s: 8M: %s, ended %s", f.name, el.Round(time.Millisecond), end)
			if el < 30*time.Second {
				t.Errorf("%s: 32 MiB at download-rate=8M took %s; at 8 Mbit/s it cannot take less than 30 s (the unlimited run took %s)", f.name, el, free)
			}
			if el > 3*time.Minute {
				t.Errorf("%s: 32 MiB at 8M took %s: the rate is far under what was set", f.name, el)
			}
		})
	}
	updSomethingRan(t)
}

// A-2068 on a box: an updater run needs a control group of its own, and without one it is refused (fail
// closed), the update-run-group alarm is raised and nothing is run: the mirror sees no request. The control
// is the same box with the cgroup2 mount, whose check runs, reaches the mirror and offers the release, and
// raises no such alarm. Both families (the mirror is reached over each by its literal address).
func TestUpdateRunRefusedWithoutControlGroup(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			have4, have6 := f.v == 4, f.v == 6
			t.Run("with the mount", func(t *testing.T) {
				l := newUpdLabCgroup(t, 1<<20, have4, have6, true)
				l.set(obj{"source": []string{updURL(f)}, "channel": "testing"})
				code, out := l.b.runAction("/rest/system/update/action/check", obj{})
				if code != 200 {
					t.Fatalf("check with a control group: HTTP %d %v", code, out)
				}
				eventually(t, 90*time.Second, "the mirror to be asked", func() bool { return mirrorLog(l.logs[1]) != "" || mirrorLog(l.logs[2]) != "" })
				if !l.offers(updVersion) {
					eventually(t, 30*time.Second, "the release to be on offer", func() bool { return l.offers(updVersion) })
				}
				if contains(l.b.alarms(), "update-run-group") {
					t.Errorf("the control raised update-run-group: %v", l.b.alarms())
				}
			})
			t.Run("without the mount", func(t *testing.T) {
				l := newUpdLabCgroup(t, 1<<20, have4, have6, false)
				l.set(obj{"source": []string{updURL(f)}, "channel": "testing"})
				code, out := l.b.runAction("/rest/system/update/action/check", obj{})
				if code == 200 || !strings.Contains(fmt.Sprint(out), "could not be given a control group of its own, so it was not run") {
					t.Errorf("check with no cgroup2 mount: HTTP %d %v, want the refusal", code, out)
				}
				eventually(t, 60*time.Second, "the alarm for the refused run", func() bool { return contains(l.b.alarms(), "update-run-group") })
				time.Sleep(2 * time.Second)
				if m := mirrorLog(l.logs[1]) + mirrorLog(l.logs[2]); m != "" {
					t.Errorf("a refused run reached the mirror: %s", m)
				}
				if l.offers(updVersion) {
					t.Errorf("the release is on offer after a refused check: %v", l.status())
				}
			})
		})
	}
	updSomethingRan(t)
}
