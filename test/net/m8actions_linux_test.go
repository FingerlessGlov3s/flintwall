//go:build linux

package nettest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/ipfam"
)

// The actions work in a namespace: the real flintwalld and flintwall-web, the CLI as a client,
// both families on the web port. Expected results come from the files' own hashes and the policy each test
// states, not from the product.

// corePID is the daemon's pid: the box's command is a chain of execs, so it is the pid itself or a child.
func corePID(t *testing.T, b *Box) string {
	t.Helper()
	pid := strconv.Itoa(b.cmd.Process.Pid)
	isCore := func(p string) bool {
		c, _ := os.ReadFile("/proc/" + p + "/cmdline")
		return bytes.Contains(c, []byte("flintwalld"))
	}
	if isCore(pid) {
		return pid
	}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		st, _ := os.ReadFile("/proc/" + e.Name() + "/stat")
		f := strings.Fields(string(st))
		if len(f) > 3 && f[3] == pid && isCore(e.Name()) {
			return e.Name()
		}
	}
	t.Fatalf("no flintwalld under pid %s", pid)
	return ""
}

func kib(t *testing.T, pid, field string) int {
	t.Helper()
	f := strings.Fields(procField(t, pid, field))
	n, _ := strconv.Atoi(f[0])
	return n
}

// flintRun runs the CLI against the box's socket with one command line and the given standard input.
func flintRun(t *testing.T, b *Box, stdin io.Reader, line string) (string, error) {
	t.Helper()
	cmd := exec.Command(filepath.Join(b.bin, "flint"), "--socket", b.socket, "-c", line)
	cmd.Stdin = stdin
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func sha256File(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// webLogin logs a user in over the web port at base and gives the cookie and the page's CSRF token.
func webLogin(t *testing.T, h *fwHost, base, user, pw string) (cookie, csrf string) {
	t.Helper()
	code, ck := formLogin(h, base, user, pw)
	if code != "303" || ck == "" {
		t.Fatalf("login of %s at %s: %s", user, base, code)
	}
	_, page := get(h, base+"/login", "-H", "Cookie: "+ck) // the page without script; "/" is the single-page app, with no token in it
	csrf = between(page, `name="csrf" value="`, `"`)
	if csrf == "" {
		t.Fatalf("no CSRF token on the page at %s", base)
	}
	return ck, csrf
}

// fetchTo fetches a URL with a session's cookie into a file, with the response headers in another, and gives the status.
func fetchTo(h *fwHost, url, cookie, out, hdr string) string {
	code, _ := h.ns.Try("curl", "-sk", "--max-time", "180", "-H", "Cookie: "+cookie, "-o", out, "-D", hdr, "-w", "%{http_code}", url)
	return strings.TrimSpace(code)
}

// webPost posts a JSON file as a user of the web port.
func webPost(h *fwHost, base, path, cookie, csrf, bodyFile string) (code, body string) {
	args := []string{"-X", "POST", "-H", "Cookie: " + cookie, "-H", "X-Flintwall-CSRF: " + csrf, "-H", "Sec-Fetch-Site: same-origin",
		"-H", "Content-Type: application/json", "--max-time", "120"}
	if bodyFile != "" {
		args = append(args, "--data-binary", "@"+bodyFile)
	} else {
		args = append(args, "-d", "{}")
	}
	return get(h, base+path, args...)
}

// T-ACTIONS-1 (A-2714, A-3499): a backup of 20 MiB, more than the 16 MiB a request body may be,
// is put on the box in chunks and taken off it, through the CLI and through the web port, over both
// families, each time with the file's own hash compared. The file is made by the box (a real backup's
// header, then 20 MiB of random bytes, which the upload accepts: it checks the header and the size).
// The core's own memory is read around the web download: it never holds the file, so its peak does not
// grow by the file's size (the control is the file's size, which a copy in memory would show). A ticket
// is for the session that asked: another login's request for it is 404 (its owner's, 200).
func TestBackupBigRoundTrip(t *testing.T) {
	r := newWebRig(t, func(x *Tx, _ *webRig) {
		x.Set("/system/backup", "", obj{"passphrase": bakPass, "local-keep": 5})
	})
	b := r.b
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	// A real header: a small backup made by the box, taken off through the CLI.
	made := b.Action("/rest/system/backup/action/create", obj{})
	small := fmt.Sprint(made["file"])
	smallPath := filepath.Join(dir, "small.fwbak")
	if out, err := flintRun(t, b, nil, "/system/backup download file="+small+" to="+smallPath); err != nil {
		t.Fatalf("CLI download of the small one: %v\n%s", err, out)
	}
	head, _ := os.ReadFile(smallPath)
	if len(head) < 100 {
		t.Fatalf("the small backup is %d bytes", len(head))
	}
	pad := make([]byte, 20<<20)
	rand.Read(pad)
	bigPath := filepath.Join(dir, "big.fwbak")
	big := append(append([]byte{}, head...), pad...)
	if err := os.WriteFile(bigPath, big, 0o644); err != nil {
		t.Fatal(err)
	}
	want := sha256File(t, bigPath)
	pid := corePID(t, b)

	// Through the CLI: standard input in chunks, then down again.
	f, _ := os.Open(bigPath)
	if out, err := flintRun(t, b, f, "/system/backup upload file=cli-big.fwbak"); err != nil {
		t.Fatalf("CLI upload: %v\n%s", err, out)
	}
	f.Close()
	cliBack := filepath.Join(dir, "cli-back.fwbak")
	if out, err := flintRun(t, b, nil, "/system/backup download file=cli-big.fwbak to="+cliBack); err != nil {
		t.Fatalf("CLI download: %v\n%s", err, out)
	}
	if got := sha256File(t, cliBack); got != want {
		t.Errorf("CLI round trip: %s, want %s", got, want)
	}
	// Control: the CLI refuses to write over a file without force, and with force does.
	if out, err := flintRun(t, b, nil, "/system/backup download file=cli-big.fwbak to="+cliBack); err == nil {
		t.Errorf("the CLI wrote over a file with no force: %s", out)
	}
	if out, err := flintRun(t, b, nil, "/system/backup download file=cli-big.fwbak force to="+cliBack); err != nil {
		t.Errorf("force: %v %s", err, out)
	}

	// Through the web port, both families.
	for _, fam := range fams {
		name := fam.pick("IPv4", "IPv6")
		base := webURL(r.mgmt.gw(fam), 443, "")
		ck, csrf := webLogin(t, r.mgmt, base, "alice", webPW)
		file := "web-" + fam.pick("v4", "v6") + ".fwbak"
		// Up, in chunks of 4 MiB.
		const chunk = 4 << 20
		for off := 0; off < len(big); off += chunk {
			end := min(off+chunk, len(big))
			body := obj{"file": file, "offset": off, "data": base64.StdEncoding.EncodeToString(big[off:end])}
			if end == len(big) {
				body["done"] = true
				body["sha256"] = want
			}
			bf := filepath.Join(dir, "chunk.json")
			data, _ := json.Marshal(body)
			os.WriteFile(bf, data, 0o644)
			if code, out := webPost(r.mgmt, base, "/rest/system/backup/action/upload", ck, csrf, bf); code != "200" {
				t.Fatalf("%s: upload chunk at %d: %s %s", name, off, code, out)
			}
		}
		// Down: the answer names a file and a ticket; the ticket is fetched as a stream.
		bf := filepath.Join(dir, "dl.json")
		os.WriteFile(bf, []byte(`{"file":"`+file+`"}`), 0o644)
		before := kib(t, pid, "VmHWM")
		code, out := webPost(r.mgmt, base, "/rest/system/backup/action/download", ck, csrf, bf)
		if code != "200" {
			t.Fatalf("%s: download: %s %s", name, code, out)
		}
		var ans struct {
			File struct {
				Name, SHA256, Href string
				Size               int64
			}
		}
		json.Unmarshal([]byte(out), &ans)
		if ans.File.Href == "" || ans.File.SHA256 != want || ans.File.Size != int64(len(big)) {
			t.Fatalf("%s: the answer: %s", name, out)
		}
		got := filepath.Join(dir, "web-back-"+fam.pick("v4", "v6"))
		hdrFile := filepath.Join(dir, "hdr-"+fam.pick("v4", "v6"))
		if c := fetchTo(r.mgmt, base+ans.File.Href, ck, got, hdrFile); c != "200" {
			t.Fatalf("%s: fetching the ticket: %s", name, c)
		}
		if h := sha256File(t, got); h != want {
			t.Errorf("%s: the file fetched through the web port is %s, want %s", name, h, want)
		}
		hdr, _ := os.ReadFile(hdrFile)
		if !strings.Contains(strings.ToLower(string(hdr)), "x-content-sha256: "+want) || !strings.Contains(strings.ToLower(string(hdr)), "content-disposition: attachment") {
			t.Errorf("%s: headers: %s", name, hdr)
		}
		after := kib(t, pid, "VmHWM")
		t.Logf("%s: the core's peak resident size %d KiB before the 20 MiB download, %d KiB after", name, before, after)
		if grew := after - before; grew > 16<<10 {
			t.Errorf("%s: the core's peak grew %d KiB for a %d KiB file: it held it", name, grew, len(big)>>10)
		}
		// Another login's request for the same ticket is refused; its owner's again works (the control).
		ck2, _ := webLogin(t, r.mgmt, base, "alice", webPW)
		if c := fetchTo(r.mgmt, base+ans.File.Href, ck2, "/dev/null", "/dev/null"); c != "404" {
			t.Errorf("%s: another session's request for the ticket: %s", name, c)
		}
		if c := fetchTo(r.mgmt, base+ans.File.Href, ck, "/dev/null", "/dev/null"); c != "200" {
			t.Errorf("%s: its own session's second start: %s", name, c)
		}
	}
	// What the web port put there is the same file, taken off through the CLI.
	for _, n := range []string{"web-v4", "web-v6"} {
		p := filepath.Join(dir, n+"-cli.fwbak")
		if out, err := flintRun(t, b, nil, "/system/backup download file="+n+".fwbak to="+p); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if h := sha256File(t, p); h != want {
			t.Errorf("%s through the CLI: %s", n, h)
		}
	}
	// A body over 16 MiB is 413 from the core with its own code (through the socket); the web port's own
	// answer is logged, since the web process answers it before the core does.
	if code, data := b.do("POST", "/rest/system/backup/action/upload", "", json.RawMessage(append(append([]byte(`{"file":"x.fwbak","data":"`), bytes.Repeat([]byte("A"), 17<<20)...), []byte(`"}`)...))); code != 413 || !bytes.Contains(data, []byte("E-BODY-2")) {
		t.Errorf("a 17 MiB body to the core: %d %.200s", code, data)
	}
	ck, csrf := webLogin(t, r.mgmt, webURL(r.mgmt.gw4, 443, ""), "alice", webPW)
	huge := filepath.Join(dir, "huge.json")
	os.WriteFile(huge, append(append([]byte(`{"file":"x.fwbak","data":"`), bytes.Repeat([]byte("A"), 17<<20)...), []byte(`"}`)...), 0o644)
	c, out := webPost(r.mgmt, webURL(r.mgmt.gw4, 443, ""), "/rest/system/backup/action/upload", ck, csrf, huge)
	t.Logf("a 17 MiB body to the web port: %s %.120s", c, out)
}

// T-ACTIONS-2 (A-3491): a user in the read group runs the show-only actions over the web port and
// is not refused (they read, on both families), and is refused one that changes something (the control); a
// user holding commit runs each ten times and the audit log does not grow by one record for them, where a
// changing action leaves one each time.
func TestShowOnlyActionsAreForReaders(t *testing.T) {
	r := newWebRig(t, func(x *Tx, _ *webRig) {
		x.Add("/system/user/group", obj{"name": "viewers", "path-rules": []string{"/:read"}, "login-channels": []string{"web"}})
		x.Add("/system/user", obj{"name": "rita", "group": "viewers", "password": webPW, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
	})
	b := r.b
	showOnly := []string{"/routing/bird/action/show-config", "/routing/bird/action/configure-check", "/routing/bfd/session/action/show-sessions",
		"/system/disk/action/history", "/routing/table/action/show-routes", "/system/user/group/action/builtins"}
	for _, fam := range fams {
		name := fam.pick("IPv4", "IPv6")
		base := webURL(r.mgmt.gw(fam), 443, "")
		ck, csrf := webLogin(t, r.mgmt, base, "rita", webPW)
		for _, p := range showOnly {
			c, out := webPost(r.mgmt, base, "/rest"+p, ck, csrf, "")
			if c == "403" {
				t.Errorf("%s: a reader was refused %s: %.200s", name, p, out)
			}
		}
		// The control: a reader cannot run an action that changes the box.
		if c, out := webPost(r.mgmt, base, "/rest/routing/bird/action/restart", ck, csrf, ""); c != "403" {
			t.Errorf("%s: a reader's restart of BIRD: %s %.200s", name, c, out)
		}
	}
	count := func() int {
		ents, _ := b.Get("/rest/audit?limit=10000")["entries"].([]any)
		return len(ents)
	}
	ak, acsrf := webLogin(t, r.mgmt, webURL(r.mgmt.gw4, 443, ""), "alice", webPW)
	base := webURL(r.mgmt.gw4, 443, "")
	before := count()
	for i := 0; i < 10; i++ {
		for _, p := range showOnly {
			webPost(r.mgmt, base, "/rest"+p, ak, acsrf, "")
		}
	}
	if after := count(); after != before {
		t.Errorf("the audit log grew by %d records for read-only actions", after-before)
	}
	// The control: an action that changes something is recorded each time.
	before = count()
	for i := 0; i < 3; i++ {
		webPost(r.mgmt, base, "/rest/system/disk/action/sync-esp", ak, acsrf, "")
	}
	if after := count(); after-before < 3 {
		t.Errorf("a changing action left %d records in 3 runs", after-before)
	}
}

// T-ACTIONS-3 (A-3475): a job outlives the CLI that started it. The support bundle is a job; the
// CLI that starts it is killed as soon as it says the job started, the job goes on and ends done, its
// owner reads it from another connection, and its result's file is not fetchable by another session (404).
// The control is a CLI that stays: it ends with the bundle on disk.
func TestJobOutlivesTheCLI(t *testing.T) {
	b := newFWBox(t, "fw")
	b.Start()
	dir := t.TempDir()
	// A CLI that stays to the end.
	stay := filepath.Join(dir, "stay.tgz")
	if out, err := flintRun(t, b, nil, "/system/health support-bundle to="+stay); err != nil {
		t.Fatalf("a CLI that stays: %v\n%s", err, out)
	}
	if st, err := os.Stat(stay); err != nil || st.Size() < 1000 {
		t.Fatalf("the bundle: %v", err)
	}
	// A CLI killed after the job started.
	cmd := exec.Command(filepath.Join(b.bin, "flint"), "--socket", b.socket, "-c", "/system/health support-bundle to="+filepath.Join(dir, "never.tgz"))
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		var all []byte
		for {
			n, err := pr.Read(buf)
			all = append(all, buf[:n]...)
			if i := strings.Index(string(all), "started job "); i >= 0 {
				rest := string(all[i+len("started job "):])
				if j := strings.IndexAny(rest, "\r\n"); j > 0 {
					started <- rest[:j]
					io.Copy(io.Discard, pr)
					return
				}
			}
			if err != nil {
				close(started)
				return
			}
		}
	}()
	var id string
	select {
	case id = <-started:
	case <-time.After(60 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the CLI never said a job started")
	}
	cmd.Process.Kill()
	cmd.Wait()
	pw.Close()
	if id == "" {
		t.Fatal("no job id")
	}
	var job obj
	eventually(t, 120*time.Second, "the job ends done after its CLI was killed", func() bool {
		j, _ := b.Get("/rest/job/" + id)["job"].(obj)
		job = j
		return j["state"] == "done"
	})
	file, _ := job["result"].(obj)["file"].(obj)
	if file["href"] == nil || file["size"] == nil {
		t.Fatalf("the job's result has no file: %v", job["result"])
	}
	// The ticket was the killed session's: the box's own peer (no session) cannot fetch it.
	if code, _ := b.do("GET", fmt.Sprint(file["href"]), "", nil); code != 404 {
		t.Errorf("another session fetched the dropped CLI's file: %d", code)
	}
	// The job is listed for its user, and can be forgotten.
	if !strings.Contains(fmt.Sprint(b.Get("/rest/job")), id) {
		t.Error("the finished job is not in the list")
	}
	if code, _ := b.do("DELETE", "/rest/job/"+id, "", nil); code != 204 {
		t.Errorf("forgetting the job: %d", code)
	}
}

// T-ACTIONS-4 (A-3477): a kernel route table of 200,000 routes, 100,000 of each family, loaded with
// ip's batch mode, is read in pages through a cursor: every route comes once, in a stable order, with more
// on every page but the last. The control: with no limit the same read is refused as too big, as it was.
// The core's peak memory is logged around the paged read.
func TestRouteViewPaging(t *testing.T) {
	b := newFWBox(t, "fw")
	b.Start()
	const per = 100000
	dir := t.TempDir()
	for _, fam := range []struct {
		flag string
		gen  func(i int) string
	}{
		{"-4", func(i int) string {
			a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
			return fmt.Sprintf("route add blackhole %s/32", a)
		}},
		{"-6", func(i int) string {
			a := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)})
			return fmt.Sprintf("route add blackhole %s/128", a)
		}},
	} {
		var sb strings.Builder
		for i := 1; i <= per; i++ {
			sb.WriteString(fam.gen(i) + "\n")
		}
		f := filepath.Join(dir, "routes"+fam.flag)
		os.WriteFile(f, []byte(sb.String()), 0o644)
		b.NS.IP(fam.flag, "-batch", f)
	}
	// Destinations held at two metrics, in both families: the lower is the active one, the higher says why not.
	dup := map[string]bool{} // key -> the row is the active one
	for _, d := range []struct{ fam, dst string }{{"-4", "198.51.100.0/24"}, {"-6", "2001:db8:98::/48"}} {
		b.NS.IP(d.fam, "route", "add", "blackhole", d.dst, "metric", "100")
		b.NS.IP(d.fam, "route", "add", "blackhole", d.dst, "metric", "200")
		dup["main|"+d.dst+"|100"] = true
		dup["main|"+d.dst+"|200"] = false
	}
	pid := corePID(t, b)
	before := kib(t, pid, "VmHWM")
	seen := map[string]bool{}
	pages := 0
	// Each family's kernel view is paged on its own; the order is checked within each.
	for _, table := range []string{ipfam.Route4, ipfam.Route6} {
		var order []string
		next := ""
		for {
			path := "/rest" + table + "?view=kernel&limit=5000"
			if next != "" {
				path += "&after=" + next
			}
			var doc obj
			eventually(t, 60*time.Second, "a page", func() bool {
				code, data := b.do("GET", path, "", nil)
				if code != 200 {
					t.Logf("page %d: %d %.200s", pages, code, data)
					return false
				}
				doc = nil
				json.Unmarshal(data, &doc)
				return true
			})
			rows, _ := doc["rows"].([]any)
			for _, rr := range rows {
				m := rr.(obj)
				k := fmt.Sprint(m["table"], "|", m["dst-address"], "|", m["metric"])
				if seen[k] {
					t.Fatalf("route %s came twice", k)
				}
				seen[k] = true
				order = append(order, k)
				if want, ok := dup[k]; ok {
					if m["active"] != want || (!want && m["inactive-reason"] == nil) || (want && m["inactive-reason"] != nil) {
						t.Errorf("route %s: active %v, inactive-reason %v; want active %v", k, m["active"], m["inactive-reason"], want)
					}
					delete(dup, k)
				}
			}
			pages++
			if doc["more"] != true {
				break
			}
			next, _ = doc["next"].(string)
			if next == "" {
				t.Fatalf("more without next on page %d", pages)
			}
		}
		for i := 1; i < len(order); i++ {
			if order[i] <= order[i-1] {
				t.Fatalf("the pages are not in order at %d: %s then %s", i, order[i-1], order[i])
			}
		}
	}
	after := kib(t, pid, "VmHWM")
	t.Logf("%d routes read in %d pages; the core's peak resident size %d KiB before, %d KiB after", len(seen), pages, before, after)
	if len(dup) != 0 {
		t.Errorf("the routes held at two metrics that were not read: %v", dup)
	}
	// The page, not the table: the unpaged read of this table kept 372 MiB more than the core had before; a page of
	// 5,000 rows measured 172 MiB in the lab (the rest is the collector letting garbage grow); the bar is under what holding the table cost.
	if grown := after - before; grown > 250*1024 {
		t.Errorf("the core's peak grew by %d KiB reading %d routes in pages: the table is being held", grown, len(seen))
	}
	if len(seen) < 2*per {
		t.Errorf("only %d of the %d routes were read", len(seen), 2*per)
	}
	// The control: unpaged, a table this size is refused, as it always was.
	for _, table := range []string{ipfam.Route4, ipfam.Route6} {
		if code, data := b.do("GET", "/rest"+table+"?view=kernel", "", nil); code != 400 || !strings.Contains(string(data), "narrow") {
			t.Errorf("the unpaged read of %d %s routes: %d %.200s", per, table, code, data)
		}
	}
}
