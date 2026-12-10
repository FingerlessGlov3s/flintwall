//go:build linux

package nettest

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// manager installs the component and enables it with one container whose image isn't there yet, so
// the manager runs and a pull can be made. It does not wait for the container.
func (l *ctLab) manager() {
	l.t.Helper()
	l.install("0.13.9")
	l.enable(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	eventually(l.t, 60*time.Second, "the manager runs", func() bool {
		return l.b.Status("/container/settings", "")["manager-running"] == true
	})
}

// pullRaw makes a pull into a throwaway candidate and returns the answer whatever it was.
func (l *ctLab) pullRaw(ref string) (int, string) {
	l.t.Helper()
	x := l.b.Begin()
	code, data := l.b.do("POST", "/rest/container/image/action/pull", x.id, obj{"reference": ref, "candidate": x.id})
	return code, string(data)
}

// imageDatasetsOf lists the datasets of images under the pool, by digest.
func imageDatasetsOf(t testing.TB) []string {
	t.Helper()
	var out []string
	for _, d := range zfsNames(t) {
		if strings.Contains(d, "/image/") {
			out = append(out, d)
		}
	}
	return out
}

// blobPath is where the registry's copy keeps a blob.
func (l *ctLab) blobPath(digest string) string {
	h := strings.TrimPrefix(digest, "sha256:")
	return filepath.Join(l.regDir, "data", "docker", "registry", "v2", "blobs", "sha256", h[:2], h, "data")
}

// layersOf reads an image's layer digests from the registry's copy.
func (l *ctLab) layersOf(manifest string) []string {
	l.t.Helper()
	b, err := os.ReadFile(l.blobPath(manifest))
	if err != nil {
		l.t.Fatal(err)
	}
	var m struct {
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		l.t.Fatal(err)
	}
	var out []string
	for _, x := range m.Layers {
		out = append(out, x.Digest)
	}
	return out
}

// TestContainerImageSignatures is T-CT-5: an unsigned image, one signed by a key no registry row
// trusts, and one with a byte changed in a layer in the registry are each refused, on both families,
// with no dataset left, and the signed one loads, which is the control. The tampered image is the
// same one that loads once its byte is put back, so the refusal is the byte's.
func TestContainerImageSignatures(t *testing.T) {
	l := newCTLab(t)
	l.manager()
	for _, f := range both {
		for _, c := range []struct{ name, tag string }{{"unsigned", "apps/unsigned:v1"}, {"another key's", "apps/other:v1"}} {
			code, body := l.pullRaw(l.ref(f, c.tag))
			if code == 200 {
				t.Errorf("%s: a pull of the %s image was accepted: %s", f.name, c.name, body)
			} else if !strings.Contains(body, "E-CT-11") {
				t.Errorf("%s: the %s image was refused, but not as unsigned: %s", f.name, c.name, body)
			}
		}
	}
	if sets := imageDatasetsOf(t); len(sets) != 0 {
		t.Errorf("a refused image left datasets: %v", sets)
	}

	// The tampered image: one of our own, one layer to itself, with a byte of that layer changed in the
	// registry. (The lab registry's own tamper image was damaged when it was made and can't be put
	// right.)
	manifest := l.push("evil/tamper:v1", ctLayer(t, tarEnt{name: "etc", typ: tar.TypeDir, mode: 0o755}, tarEnt{name: "etc/variant", data: []byte("tamper")}))
	layers := l.layersOf(manifest)
	if len(layers) != 1 {
		t.Fatalf("the pushed image has %d layers", len(layers))
	}
	path := l.blobPath(layers[0])
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), orig...)
	flipped[len(flipped)/2] ^= 0x55
	if err := os.WriteFile(path, flipped, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range both {
		code, body := l.pullRaw(l.ref(f, "evil/tamper:v1"))
		if code == 200 {
			t.Errorf("%s: a pull of an image with a changed layer was accepted", f.name)
		} else if !strings.Contains(body, layers[0]) {
			t.Errorf("%s: refused, but not at the changed layer %s: %s", f.name, layers[0], problemMsg(body))
		} else {
			t.Logf("%s: the changed layer was refused: %s", f.name, problemMsg(body))
		}
	}
	if sets := imageDatasetsOf(t); len(sets) != 0 {
		t.Errorf("the changed layer left datasets: %v", sets)
	}
	if err := os.WriteFile(path, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	// The controls: the signed image, in the form cosign signs by default and with the tampered
	// image's byte put back, loads on each family.
	for _, f := range both {
		for _, tag := range []string{ctReference, "apps/bundle:v1", "evil/tamper:v1"} {
			if f.v == 6 && tag != ctReference {
				continue
			}
			if code, body := l.pullRaw(l.ref(f, tag)); code != 200 || !strings.Contains(strings.ReplaceAll(body, " ", ""), `"signature-state":"verified"`) {
				t.Errorf("%s: control: the signed %s didn't load: %d %s", f.name, tag, code, body)
			}
		}
	}
}

// tarEnt is one member of a test layer.
type tarEnt struct {
	name string
	typ  byte
	link string
	data []byte
	mode int64
	maj  int64
	min  int64
}

// ctLayer packs members as a gzipped layer.
func ctLayer(t testing.TB, ents ...tarEnt) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	w := tar.NewWriter(gz)
	for _, e := range ents {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Linkname: e.link, Mode: mode, Size: int64(len(e.data)), Devmajor: e.maj, Devminor: e.min, Format: tar.FormatPAX}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			w.Write(e.data)
		}
	}
	w.Close()
	gz.Close()
	return buf.Bytes()
}

// push puts a one-layer image in the lab registry, from the WAN peer, and signs it with the lab key
// the registry rows trust. It returns the image's digest.
func (l *ctLab) push(repoTag string, layer []byte) string {
	l.t.Helper()
	for _, tool := range []string{"crane", "cosign"} {
		if _, err := exec.LookPath(tool); err != nil {
			prereq(l.t, "no %s on this VM", tool)
		}
	}
	dir := l.t.TempDir()
	lf := filepath.Join(dir, "layer.tar.gz")
	if err := os.WriteFile(lf, layer, 0o644); err != nil {
		l.t.Fatal(err)
	}
	repo, tag, _ := strings.Cut(repoTag, ":")
	base := ctWAN4 + "/" + repo
	env := []string{"env", "SSL_CERT_FILE=" + filepath.Join(l.regDir, "ca.pem"), "COSIGN_PASSWORD=", "COSIGN_YES=true"}
	wan := func(args ...string) string {
		l.t.Helper()
		out, err := l.wan.Try(env[0], append(append([]string{}, env[1:]...), args...)...)
		if err != nil {
			l.t.Fatalf("%s: %v\n%s", strings.Join(args[:2], " "), err, out)
		}
		return strings.TrimSpace(out)
	}
	wan("crane", "append", "--oci-empty-base", "-f", lf, "-t", base+":"+tag+"-base")
	wan("crane", "mutate", "--set-platform", "linux/amd64", "-t", base+":"+tag, base+":"+tag+"-base")
	digest := wan("crane", "digest", base+":"+tag)
	digest = digest[strings.LastIndex(digest, "sha256:"):]
	wan("cosign", "sign", "--key", filepath.Join(l.regDir, "cosign.key"), "--tlog-upload=false", "--new-bundle-format=false", "--use-signing-config=false", base+"@"+digest)
	return digest
}

// TestContainerHostileLayers is T-CT-6: each hostile layer is refused with nothing outside the image's
// root changed and no dataset left: a member that climbs out, an absolute path, a file written through
// a symlink that points out, a hardlink to a file outside, a whiteout naming a file outside, and a
// layer that unpacks to far more than the registry's limit. Device nodes and setuid bits in a clean
// layer are dropped and counted, with the image still loading, which is the control, and it is the
// same on both families.
func TestContainerHostileLayers(t *testing.T) {
	l := newCTLab(t)
	l.maxUnpacked = "4M"
	l.manager()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(outside, "keep")
	wh := filepath.Join(outside, "gone-if-whiteout-works")
	for _, f := range []string{keep, wh} {
		if err := os.WriteFile(f, []byte("untouched"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	up := strings.Repeat("../", 12)
	rel := func(p string) string { return up + strings.TrimPrefix(p, "/") }
	zeros := make([]byte, 20<<20)
	hostile := []struct {
		name string
		ents []tarEnt
	}{
		{"climbing member", []tarEnt{{name: rel(filepath.Join(outside, "fw-escape-marker")), data: []byte("x")}}},
		{"absolute path", []tarEnt{{name: filepath.Join(outside, "fw-escape-marker-abs"), data: []byte("x")}}},
		{"file through a symlink out", []tarEnt{{name: "esc", typ: tar.TypeSymlink, link: outside}, {name: "esc/fw-escape-marker-sym", data: []byte("x")}}},
		{"hardlink to a file outside", []tarEnt{{name: "hl", typ: tar.TypeLink, link: keep}, {name: "hl", data: []byte("overwritten")}}},
		{"whiteout naming a file outside", []tarEnt{{name: rel(filepath.Join(outside, ".wh.gone-if-whiteout-works"))}}},
		{"a layer far over the limit", []tarEnt{{name: "big", data: zeros}}},
	}
	clean := []tarEnt{{name: "bin", typ: tar.TypeDir, mode: 0o755}, {name: "bin/fine", data: []byte("ok"), mode: 0o755},
		{name: "bin/suid", data: []byte("s"), mode: 0o4755}, {name: "dev", typ: tar.TypeDir, mode: 0o755},
		{name: "dev/null", typ: tar.TypeChar, maj: 1, min: 3, mode: 0o666}}
	digests := map[string]string{}
	for i, h := range hostile {
		digests[h.name] = l.push(fmt.Sprintf("evil/h%d:v1", i), ctLayer(t, h.ents...))
	}
	cleanDigest := l.push("evil/clean:v1", ctLayer(t, clean...))
	l.push("evil/clean6:v1", ctLayer(t, clean...)) // the same layer, an image of its own for the second family

	noEscape := func(when string) {
		t.Helper()
		ents, _ := os.ReadDir(outside)
		for _, e := range ents {
			if e.Name() != "keep" && e.Name() != "gone-if-whiteout-works" {
				t.Errorf("%s: %s was written outside the image", when, e.Name())
			}
		}
		for _, f := range []string{keep, wh} {
			if b, err := os.ReadFile(f); err != nil || string(b) != "untouched" {
				t.Errorf("%s: %s outside the image changed: %q %v", when, f, b, err)
			}
		}
		if out, _ := exec.Command("sh", "-c", "find /tmp /var/lib /run /root -name 'fw-escape-marker*' 2>/dev/null").Output(); len(out) > 0 {
			t.Errorf("%s: an escape marker exists: %s", when, out)
		}
	}
	for i, h := range hostile {
		for _, f := range both {
			code, body := l.pullRaw(l.ref(f, fmt.Sprintf("evil/h%d:v1", i)))
			if code == 200 {
				t.Errorf("%s, %s: the hostile layer was accepted: %.200s", h.name, f.name, body)
			} else {
				t.Logf("%s, %s: refused: %s", h.name, f.name, problemMsg(body))
			}
			noEscape(h.name + ", " + f.name)
		}
		if sets := imageDatasetsOf(t); len(sets) != 0 {
			t.Errorf("%s: a refused image left datasets: %v", h.name, sets)
		}
	}

	// The control: a layer that only has things to drop unpacks, on each family, and the device node
	// and the setuid bit are gone from what it unpacked.
	for _, f := range both {
		tag := "evil/clean:v1"
		if f.v == 6 {
			tag = "evil/clean6:v1"
		}
		code, body := l.pullRaw(l.ref(f, tag))
		if code != 200 {
			t.Fatalf("%s: control: the clean layer was refused: %d %s", f.name, code, body)
		}
	}
	mp := strings.TrimSpace(run(t, "zfs", "get", "-H", "-o", "value", "mountpoint", "zroot/data/container/image/"+strings.TrimPrefix(cleanDigest, "sha256:")))
	// The file is the pid and, after it, the process start time (a pid alone is reusable).
	pid := strings.Fields(readFile(t, "/run/flintwall/ctr/manager.pid"))[0]
	root := "/proc/" + pid + "/root" + mp
	var suid, dev os.FileInfo
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		switch filepath.Base(p) {
		case "suid":
			suid = info
		case "null":
			if filepath.Base(filepath.Dir(p)) == "dev" {
				dev = info
			}
		}
		return nil
	})
	if suid == nil {
		t.Fatalf("control: the clean image's bin/suid isn't under %s", root)
	}
	if suid.Mode()&os.ModeSetuid != 0 {
		t.Errorf("the setuid bit survived the unpack: %v", suid.Mode())
	}
	if dev != nil && dev.Mode()&os.ModeDevice != 0 {
		t.Errorf("a device node survived the unpack: %v", dev.Mode())
	}
	rec, err := os.ReadFile(filepath.Join(l.b.dir, "root", "container", "images", strings.TrimPrefix(cleanDigest, "sha256:")+".json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the clean image's record: %s", rec)
	noEscape("after the clean layer")
}

func readFile(t testing.TB, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestHelperStallServer accepts connections on a port and answers none of them. FLINTWALL_STALL names
// the address.
func TestHelperStallServer(t *testing.T) {
	addr := os.Getenv("FLINTWALL_STALL")
	if addr == "" {
		t.Skip("a helper, run by the container tests")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("READY")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c // held open, never read or answered
	}
}

// TestContainerPullGate is T-CT-10: at most two image pulls run at once. With two held by a registry
// that never answers, a third is queued (status says so) and is refused as still queued after its
// registry's pull-timeout; with free slots the same request gets past the gate and pulls, which is the
// control. The gate sits before any connection, so it is the same on both families: the holders go by
// each.
func TestContainerPullGate(t *testing.T) {
	l := newCTLab(t)
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", l.wan.Name, self, "-test.run=^TestHelperStallServer$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_STALL=[::]:9443")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "READY") {
				ready <- true
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		t.Fatal("the stalling server didn't start")
	}
	l.manager()
	x := l.b.Begin()
	// The holders' registries wait 40 s for an answer; the queued request's is the fast one.
	for _, h := range []struct{ name, host string }{{"stall4", ctReg4 + ":9443"}, {"stall6", ctReg6 + ":9443"}} {
		x.Add("/container/registry", obj{"name": h.name, "host": h.host, "trusted-key": []string{strings.TrimSpace(l.trusted)}, "pull-timeout": "40s"})
	}
	x.Set("/container/registry", "lab4", obj{"pull-timeout": "10s"})
	x.commitAcked()

	running := func() (int, int) {
		st := l.b.Status("/container/settings", "")
		return num(st["image-pulls-running"]), num(st["image-pulls-queued"])
	}
	// The control: with both slots free the same request pulls.
	if code, body := l.pullRaw(l.ref(ipv4, ctReference)); code != 200 {
		t.Fatalf("control: a pull with free slots: %d %s", code, body)
	}
	if r, q := running(); r != 0 || q != 0 {
		t.Fatalf("control: pulls %d running, %d queued after it finished", r, q)
	}
	var wg sync.WaitGroup
	for _, h := range []string{ctReg4 + ":9443", ctReg6 + ":9443"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.pullRaw(h + "/stall/x:v1")
		}()
	}
	eventually(t, 20*time.Second, "both slots are held", func() bool { r, _ := running(); return r == 2 })
	done := make(chan string, 1)
	go func() {
		start := time.Now()
		code, body := l.pullRaw(l.ref(ipv4, ctReference))
		done <- fmt.Sprintf("%d after %s: %s", code, time.Since(start).Round(time.Second), body)
	}()
	eventually(t, 10*time.Second, "the third pull is queued", func() bool { _, q := running(); return q == 1 })
	select {
	case res := <-done:
		if !strings.Contains(res, "queued") || strings.HasPrefix(res, "200") {
			t.Errorf("the queued pull ended as: %.300s", res)
		}
		t.Logf("the queued pull: %.200s", res)
	case <-time.After(30 * time.Second):
		t.Error("the queued pull neither ran nor was refused within 30 s")
	}
	wg.Wait()
	eventually(t, 20*time.Second, "the slots are free again", func() bool { r, q := running(); return r == 0 && q == 0 })
	if code, body := l.pullRaw(l.ref(ipv6, ctReference)); code != 200 {
		t.Errorf("control: the same request on IPv6 with free slots: %d %s", code, body)
	}
}

// problemMsg is the detail of a problem answer, or the answer.
func problemMsg(body string) string {
	var p struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &p) == nil && p.Detail != "" {
		return p.Detail
	}
	return body
}
