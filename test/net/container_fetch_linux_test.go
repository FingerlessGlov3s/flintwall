//go:build linux

package nettest

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The image-fetch child is held down (A-2665): non-dumpable, under a seccomp filter, in a cgroup of its
// own with a memory limit. Each is read off a live child, and a pull that passes its memory limit
// fails saying so. The child of an image pull is the process `flintwall-ctr fetch`.

const ctFetchCgroup = "/sys/fs/cgroup/flintwall-containers"

// fetchChildren lists the pids of running fetch children.
func fetchChildren() []int {
	var out []int
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		a := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		if len(a) == 2 && strings.HasSuffix(a[0], "flintwall-ctr") && a[1] == "fetch" {
			out = append(out, pid)
		}
	}
	return out
}

func fetchProcField(pid int, file, name string) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, file))
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && k == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// readableAs reports whether a process of the user can read the file, with cat.
func readableAs(uid uint32, path string) bool {
	cmd := exec.Command("cat", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	return cmd.Run() == nil
}

func ctrUID(t *testing.T) uint32 {
	out, err := exec.Command("id", "-u", "flintwall-ctr").Output()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return uint32(n)
}

// TestContainerFetchChildIsHeld holds a pull open at a registry that never answers, on each family, and
// reads the live child: its seccomp mode, no_new_privs, that it is not dumpable (its /proc files are
// root's, so another process of its own user can't read its environment, while that user can read a
// dumpable process's, the control), and its cgroup with the limits the row sets. When the pull ends
// the cgroup is gone.
func TestContainerFetchChildIsHeld(t *testing.T) {
	l := newCTLab(t)
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", l.wan.Name, self, "-test.run=^TestHelperStallServer$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_STALL=[::]:9443")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	buf := make([]byte, 64)
	out.Read(buf)
	l.manager()
	x := l.b.Begin()
	for _, h := range []struct{ name, host string }{{"stall4", ctReg4 + ":9443"}, {"stall6", ctReg6 + ":9443"}} {
		x.Add("/container/registry", obj{"name": h.name, "host": h.host, "trusted-key": []string{strings.TrimSpace(l.trusted)}, "pull-timeout": "30s", "fetch-memory-max": "100M"})
	}
	x.commitAcked()
	uid := ctrUID(t)
	ctl := exec.Command("sleep", "60")
	ctl.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	if err := ctl.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctl.Process.Kill(); ctl.Wait() })
	if !readableAs(uid, fmt.Sprintf("/proc/%d/environ", ctl.Process.Pid)) {
		t.Fatal("control: the user can't read a dumpable process of its own")
	}
	if fi, err := os.Stat(fmt.Sprintf("/proc/%d/environ", ctl.Process.Pid)); err != nil || fi.Sys().(*syscall.Stat_t).Uid != uid {
		t.Fatalf("control: a dumpable process's environ should be its user's: %v %v", fi, err)
	}
	for _, f := range []struct{ name, host string }{{"IPv4", ctReg4}, {"IPv6", ctReg6}} {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); l.pullRaw(f.host + ":9443/stall/x:v1") }()
		var pid int
		eventually(t, 20*time.Second, f.name+": a fetch child runs", func() bool {
			if c := fetchChildren(); len(c) == 1 {
				pid = c[0]
				return true
			}
			return false
		})
		st := func(n string) string { return fetchProcField(pid, "status", n) }
		if got := st("Seccomp"); got != "2" {
			t.Errorf("%s: Seccomp: %q, want 2 (filter)", f.name, got)
		}
		if got := st("NoNewPrivs"); got != "1" {
			t.Errorf("%s: NoNewPrivs: %q", f.name, got)
		}
		if got := st("Uid"); !strings.HasPrefix(got, strconv.Itoa(int(uid))+"\t") {
			t.Errorf("%s: Uid: %q, want %d", f.name, got, uid)
		}
		// A non-dumpable process's files that aren't world-readable belong to root (the process's own
		// directory is always its user's), so the owner of environ is the flag read from outside.
		fi, err := os.Stat(fmt.Sprintf("/proc/%d/environ", pid))
		if err != nil || fi.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Errorf("%s: /proc/%d/environ is not root's, so the child is dumpable: %v %v", f.name, pid, fi, err)
		}
		if readableAs(uid, fmt.Sprintf("/proc/%d/environ", pid)) {
			t.Errorf("%s: a process of the child's user read its environment", f.name)
		}
		// Its cgroup: the child is in it, with the row's limit.
		var dir string
		cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
		if p, ok := strings.CutPrefix(strings.TrimSpace(string(cg)), "0::"); ok {
			dir = "/sys/fs/cgroup" + p
		}
		if !strings.HasPrefix(dir, ctFetchCgroup+"/fetch-") {
			t.Fatalf("%s: the child's cgroup is %q", f.name, dir)
		}
		rd := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, n)); return strings.TrimSpace(string(b)) }
		if got := rd("memory.max"); got != strconv.Itoa(100<<20) {
			t.Errorf("%s: memory.max %q, want the row's 100 MiB", f.name, got)
		}
		if rd("memory.swap.max") != "0" || rd("pids.max") != "256" || rd("memory.oom.group") != "1" {
			t.Errorf("%s: swap %q pids %q oom.group %q", f.name, rd("memory.swap.max"), rd("pids.max"), rd("memory.oom.group"))
		}
		t.Logf("%s: pid %d Seccomp %s NoNewPrivs %s, /proc owner uid 0, cgroup %s memory.max %s", f.name, pid, st("Seccomp"), st("NoNewPrivs"), strings.TrimPrefix(dir, "/sys/fs/cgroup"), rd("memory.max"))
		wg.Wait()
		eventually(t, 10*time.Second, f.name+": the child and its cgroup are gone", func() bool {
			_, err := os.Stat(dir)
			return err != nil && len(fetchChildren()) == 0
		})
	}
}

// bigLayer writes a gzip tar of one file of n bytes of random data, and returns its path, its digest
// and the digest of the tar inside it (the config's diff id).
func bigLayer(t *testing.T, dir string, n int64) (path, digest, diff string) {
	path = filepath.Join(dir, "big.tgz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hc, hd := sha256.New(), sha256.New()
	gz, _ := gzip.NewWriterLevel(io.MultiWriter(f, hc), gzip.BestSpeed)
	tw := tar.NewWriter(io.MultiWriter(gz, hd))
	tw.WriteHeader(&tar.Header{Name: "data.bin", Mode: 0o644, Size: n, Typeflag: tar.TypeReg})
	if _, err := io.CopyN(tw, rand.Reader, n); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	return path, "sha256:" + hex.EncodeToString(hc.Sum(nil)), "sha256:" + hex.EncodeToString(hd.Sum(nil))
}

// pushBig puts an image with one layer of n random bytes into the lab registry as big/img:v1, with curl
// from the WAN peer, and returns the layer's compressed size.
func (l *ctLab) pushBig(n int64) int64 {
	l.t.Helper()
	path, ld, diff := bigLayer(l.t, l.b.dir, n)
	st, _ := os.Stat(path)
	cfg, _ := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{diff}}})
	ch := sha256.Sum256(cfg)
	cd := "sha256:" + hex.EncodeToString(ch[:])
	man, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": ld, "size": st.Size()}}})
	base := "https://" + ctReg + "/v2/big/img"
	curl := func(args ...string) string {
		a := append([]string{"-sS", "--max-time", "300", "--cacert", filepath.Join(l.regDir, "ca.pem"), "--resolve", ctReg + ":443:" + ctWAN4}, args...)
		out, err := l.wan.Try("curl", a...)
		if err != nil {
			l.t.Fatalf("curl %v: %v\n%s", args, err, out)
		}
		return out
	}
	put := func(file, digest string) {
		hdr := curl("-i", "-X", "POST", base+"/blobs/uploads/")
		var loc string
		for _, h := range strings.Split(hdr, "\n") {
			if v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(h)), "location:"); ok {
				loc = strings.TrimSpace(strings.TrimSpace(h)[len("location:"):])
				_ = v
			}
		}
		if loc == "" {
			l.t.Fatalf("no upload location: %s", hdr)
		}
		sep := "?"
		if strings.Contains(loc, "?") {
			sep = "&"
		}
		if !strings.HasPrefix(loc, "http") {
			loc = "https://" + ctReg + loc
		}
		curl("-f", "-X", "PUT", "-H", "Content-Type: application/octet-stream", "--data-binary", "@"+file, loc+sep+"digest="+digest)
	}
	put(path, ld)
	cf := filepath.Join(l.b.dir, "cfg.json")
	os.WriteFile(cf, cfg, 0o644)
	put(cf, cd)
	mf := filepath.Join(l.b.dir, "man.json")
	os.WriteFile(mf, man, 0o644)
	curl("-f", "-X", "PUT", "-H", "Content-Type: application/vnd.oci.image.manifest.v1+json", "--data-binary", "@"+mf, base+"/manifests/v1")
	os.Remove(path)
	return st.Size()
}

// watchFetch samples the fetch child's cgroup while a pull runs: the most memory.current and anonymous
// memory it had, and the last memory.events.
type fetchPeak struct {
	mu            sync.Mutex
	cur, anon     int64
	events, where string
}

func (p *fetchPeak) watch(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(20 * time.Millisecond):
		}
		ents, _ := filepath.Glob(ctFetchCgroup + "/fetch-*")
		for _, d := range ents {
			rd := func(n string) string { b, _ := os.ReadFile(filepath.Join(d, n)); return string(b) }
			cur, _ := strconv.ParseInt(strings.TrimSpace(rd("memory.current")), 10, 64)
			var anon int64
			for _, ln := range strings.Split(rd("memory.stat"), "\n") {
				if f := strings.Fields(ln); len(f) == 2 && f[0] == "anon" {
					anon, _ = strconv.ParseInt(f[1], 10, 64)
				}
			}
			ev := rd("memory.events")
			p.mu.Lock()
			p.cur, p.anon = max(p.cur, cur), max(p.anon, anon)
			if ev != "" {
				p.events, p.where = ev, d
			}
			p.mu.Unlock()
		}
	}
}

// TestContainerFetchMemoryLimit pulls a large image (a 300 MiB layer) on IPv4 and IPv6 as the control,
// with the default limit, and logs what the child used (the measurement the default rests on). Then a
// pull with the limit set below what any child needs fails, saying it was stopped for its memory limit,
// with the kernel's own count of the kill read from the cgroup.
func TestContainerFetchMemoryLimit(t *testing.T) {
	l := newCTLab(t)
	l.manager()
	size := l.pushBig(300 << 20)
	x := l.b.Begin()
	for _, n := range []string{"lab4", "lab6"} {
		x.Set("/container/registry", n, obj{"signature-policy": "none", "force-no-signature": true, "max-image-size": "4G"})
	}
	x.commitAcked()
	for _, f := range []family{ipv4, ipv6} {
		var pk fetchPeak
		stop := make(chan struct{})
		go pk.watch(stop)
		start := time.Now()
		code, body := l.pullRaw(f.pick(ctReg4, ctReg6) + "/big/img:v1")
		close(stop)
		if code != 200 {
			t.Fatalf("control: the large pull on %v: %d %s", f.pick("IPv4", "IPv6"), code, problemMsg(body))
		}
		pk.mu.Lock()
		t.Logf("%s: a %d MiB layer pulled in %s; the child's memory.current peaked at %d MiB, anon at %d MiB (default limit %d MiB)",
			f.pick("IPv4", "IPv6"), size>>20, time.Since(start).Round(time.Second), pk.cur>>20, pk.anon>>20, 128)
		oom := strings.Contains(pk.events, "oom_kill 1") || strings.Contains(pk.events, "oom_group_kill 1")
		pk.mu.Unlock()
		if oom {
			t.Errorf("the control pull was OOM killed")
		}
		// Each pull needs a fresh image: drop the digest's dataset so the second pull is a pull, not a hit.
		for _, d := range imageDatasetsOf(t) {
			exec.Command("zfs", "destroy", "-r", "-f", d).Run()
		}
	}
	// Over the limit: the smallest the setting takes.
	x = l.b.Begin()
	x.Set("/container/registry", "lab4", obj{"fetch-memory-max": ctFetchOOMLimit})
	x.commitAcked()
	var pk fetchPeak
	stop := make(chan struct{})
	go pk.watch(stop)
	killsBefore := fetchOOMLines()
	code, body := l.pullRaw(ctReg4 + "/big/img:v1")
	close(stop)
	msg := problemMsg(body)
	if code == 200 {
		t.Fatalf("a pull under a %s limit succeeded (anon peak %d MiB)", ctFetchOOMLimit, pk.anon>>20)
	}
	t.Logf("over the limit: %d %.400s; cgroup events %q", code, msg, strings.ReplaceAll(pk.events, "\n", " "))
	if !strings.Contains(msg, "memory limit") || !strings.Contains(msg, "fetch-memory-max") {
		t.Errorf("the failure doesn't say it was the memory limit: %s", msg)
	}
	// The cgroup is gone with the child, so the kernel's own record of the kill is its log.
	if n := fetchOOMLines(); n != killsBefore+1 {
		t.Errorf("the kernel logged %d kills in a fetch cgroup, want %d", n-killsBefore, 1)
	}
	// The same image with the limit lifted pulls again: the failure was the limit's, not the image's.
	x = l.b.Begin()
	x.Set("/container/registry", "lab4", obj{"fetch-memory-max": "128M"})
	x.commitAcked()
	if code, body := l.pullRaw(ctReg4 + "/big/img:v1"); code != 200 {
		t.Errorf("control: the same pull at 128 MiB: %d %s", code, problemMsg(body))
	}
}

// fetchOOMLines counts the kernel log's OOM kills inside a fetch child's cgroup.
func fetchOOMLines() int {
	out, _ := exec.Command("dmesg").Output()
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "oom-kill:") && strings.Contains(l, "task_memcg=/flintwall-containers/fetch-") {
			n++
		}
	}
	return n
}

// ctFetchOOMLimit is fetch-memory-max's smallest value.
const ctFetchOOMLimit = "8M"

// ctPrepareLines reads each "prepare took" line the manager logged (A-2726), by container name.
func ctPrepareLines(log string) map[string][]time.Duration {
	out := map[string][]time.Duration{}
	for _, ln := range strings.Split(log, "\n") {
		i := strings.Index(ln, "container ")
		j := strings.Index(ln, ": prepare took ")
		if i < 0 || j < i {
			continue
		}
		d, err := time.ParseDuration(strings.TrimSpace(ln[j+len(": prepare took "):]))
		if err != nil {
			continue
		}
		name := ln[i+len("container ") : j]
		out[name] = append(out[name], d)
	}
	return out
}

// TestContainerPrepareTimes is CT-PREPARE-LOCK-1 (A-2726): how long a container's start takes in Prepare,
// and that the manager still answers while twenty of them are going on. Measured before Prepare moved off
// the lock: 1.2 to 1.7 s for one first start of this image, and twenty at once held the lock past the
// core's 30 s wait, so the commit that added them was reverted ("manager.sock: i/o timeout"). A container of a small image is the baseline; then an image of 60,000 files
// (120 MiB) is started by one container, then by twenty at once, the first start of each, which makes its
// clone and moves every file's owner into the container's own range. The manager logs each Prepare; the
// times are logged, and the status of the container component is read the while, to see what waits.
func TestContainerPrepareTimes(t *testing.T) {
	l := newCTLab(t)
	l.manager()
	var ents []tarEnt
	data := make([]byte, 2048)
	for d := 0; d < 600; d++ {
		ents = append(ents, tarEnt{name: fmt.Sprintf("d%d", d), typ: tar.TypeDir, mode: 0o755})
		for f := 0; f < 100; f++ {
			ents = append(ents, tarEnt{name: fmt.Sprintf("d%d/f%d", d, f), data: data})
		}
	}
	const tag = "big/many:v1"
	l.push(tag, ctLayer(t, ents...))
	l.digests[tag] = l.registryDigest(tag)
	l.pullImage(ipv4, tag)
	// t1's image is a row but not yet in the box: pulled now, t1 starts, and is the baseline.
	l.pullImage(ipv4, ctReference)
	row := func() obj {
		return obj{"image": l.pinned(ipv4, tag), "network": "apps", "command": []string{"/d0/f0"}, "restart-policy": "no"}
	}
	wait := func(names []string, what string) map[string][]time.Duration {
		var got map[string][]time.Duration
		eventually(t, 4*time.Minute, what, func() bool {
			b, _ := os.ReadFile(ctRunDir + "/manager.log")
			got = ctPrepareLines(string(b))
			for _, n := range names {
				if len(got[n]) == 0 {
					return false
				}
			}
			return true
		})
		return got
	}
	// A status read at a steady rate, to see the longest it waited while starts were going on.
	var statusMax time.Duration
	var smu sync.Mutex
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
			start := time.Now()
			l.b.Status("/container/settings", "")
			smu.Lock()
			statusMax = max(statusMax, time.Since(start))
			smu.Unlock()
		}
	}()
	defer func() { close(stop); wg.Wait() }()

	next := 50
	add := func(names ...string) {
		x := l.b.Begin()
		for _, n := range names {
			r := row()
			r["name"] = n
			r["address"], r["address6"] = fmt.Sprintf("192.0.2.%d", next), fmt.Sprintf("2001:db8:1::%x", next)
			next++
			x.Add("/container", r)
		}
		if r := x.commitAcked(); r.Status != "applied" && r.Status != "no-change" {
			t.Fatalf("commit: %s\n%s", r.Status, r.raw)
		}
	}
	lines := wait([]string{"t1"}, "the small image's container is prepared")
	t.Logf("baseline, a container of a small image: prepare %v", lines["t1"])
	add("one")
	lines = wait([]string{"one"}, "the first big container is prepared")
	t.Logf("one container's first start of the 60,000-file image: prepare %v", lines["one"])
	var names []string
	for i := 0; i < 20; i++ {
		names = append(names, fmt.Sprintf("many%d", i))
	}
	smu.Lock()
	statusMax = 0
	smu.Unlock()
	add(names...)
	lines = wait(names, "all twenty are prepared")
	var total, longest time.Duration
	for _, n := range names {
		for _, d := range lines[n] {
			total += d
			longest = max(longest, d)
		}
	}
	smu.Lock()
	t.Logf("twenty containers' first starts: each prepare took at most %s, %s added up (the time the manager's lock was held when Prepare ran inside it); the longest wait of a status read meanwhile: %s",
		longest.Round(time.Millisecond), total.Round(time.Millisecond), statusMax.Round(time.Millisecond))
	if statusMax > 3*time.Second {
		t.Errorf("a status read waited %s behind the starts: Prepare holds the manager's lock", statusMax)
	}
	smu.Unlock()
}
