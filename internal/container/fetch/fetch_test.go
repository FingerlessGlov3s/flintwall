package fetch_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/fetch"
	"flintwall.org/flintwall/internal/container/image"
	"flintwall.org/flintwall/internal/container/layer"
	"flintwall.org/flintwall/internal/container/pull"
	"flintwall.org/flintwall/internal/container/registry"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// mem is a registry's repository in memory, as the child's remote.
type mem struct {
	blobs map[string][]byte
	tags  map[string]string
	limit string
}

func (m *mem) put(b []byte) string { d := image.Digest(b); m.blobs[d] = b; return d }

func (m *mem) Manifest(_ context.Context, ref string) ([]byte, string, string, error) {
	d := ref
	if !strings.HasPrefix(ref, "sha256:") {
		d = m.tags[ref]
	}
	b, ok := m.blobs[d]
	if !ok {
		return nil, "", "", registry.ErrNotFound
	}
	mt, err := image.Kind(b, "")
	return b, mt, d, err
}

func (m *mem) Blob(_ context.Context, d string, w io.Writer, max int64) (int64, error) {
	b, ok := m.blobs[d]
	if !ok {
		return 0, registry.ErrNotFound
	}
	if int64(len(b)) > max {
		return 0, fmt.Errorf("over")
	}
	n, err := w.Write(b)
	return int64(n), err
}

func (m *mem) Referrers(context.Context, string) (image.Index, error) { return image.Index{}, nil }
func (m *mem) Check(context.Context) error                            { return nil }
func (m *mem) Limit() string                                          { return m.limit }

func js(v any) []byte { b, _ := json.Marshal(v); return b }

func layerOf(name, content string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))})
	tw.Write([]byte(content))
	tw.Close()
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write(b.Bytes())
	zw.Close()
	return z.Bytes()
}

// repo is a one-layer linux/amd64 image tagged 1.0.
func repo() (*mem, string) {
	r := &mem{blobs: map[string][]byte{}, tags: map[string]string{}, limit: "ratelimit-remaining: 99"}
	cfg := r.put([]byte(`{"architecture":"amd64","os":"linux","config":{"Cmd":["/app"]},"rootfs":{"type":"layers"}}`))
	lb := layerOf("app", "binary")
	ld := r.put(lb)
	man := r.put(js(image.Manifest{SchemaVersion: 2, MediaType: image.OCIManifest,
		Config: image.Descriptor{MediaType: image.OCIConfig, Digest: cfg, Size: int64(len(r.blobs[cfg]))},
		Layers: []image.Descriptor{{MediaType: layer.GzipType, Digest: ld, Size: int64(len(lb))}}}))
	r.tags["1.0"] = man
	return r, ld
}

// child runs Serve against remote in a goroutine, as the fetch child would, and returns the
// manager's proxy on it with the staging directory.
func child(t *testing.T, remote fetch.Remote) (*fetch.Proxy, string) {
	dir := t.TempDir()
	toChild, fromManager := io.Pipe()
	toManager, fromChild := io.Pipe()
	go func() {
		fetch.Serve(context.Background(), toChild, fromChild, remote, dir)
		fromChild.Close()
	}()
	t.Cleanup(func() { fromManager.Close() })
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return fetch.NewProxy(fromManager, toManager, root), dir
}

var ref, _ = ct.ParseRef("registry.example.org/apps/web:1.0")

var lopts = layer.Options{NoOwnership: runtime.GOOS != "linux" || os.Geteuid() != 0}

// The control: a pull through the child resolves, unpacks, and leaves nothing in staging.
func TestPullThroughTheChild(t *testing.T) {
	r, _ := repo()
	p, dir := child(t, r)
	pol := pull.Policy{Signature: "none", MaxSize: 1 << 20, MaxUnpacked: 1 << 20}
	rec, m, err := pull.Resolve(context.Background(), p, ref, pol)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	os.Mkdir(filepath.Join(out, "root"), 0o755)
	os.Mkdir(filepath.Join(out, "staging"), 0o755)
	root, _ := os.OpenRoot(filepath.Join(out, "root"))
	defer root.Close()
	if _, err := pull.Unpack(context.Background(), p, rec, m, root, pol, pull.Options{Staging: filepath.Join(out, "staging"), Layer: lopts}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(out, "root", "app")); string(got) != "binary" {
		t.Error("the layer isn't unpacked")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("the child's staging still holds %d files", len(ents))
	}
	if p.LastLimit != "ratelimit-remaining: 99" {
		t.Errorf("limit %q", p.LastLimit)
	}
	if err := p.Check(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestNotFoundCrosses(t *testing.T) {
	r, _ := repo()
	p, _ := child(t, r)
	if _, _, _, err := p.Manifest(context.Background(), "2.0"); !errors.Is(err, registry.ErrNotFound) {
		t.Errorf("got %v", err)
	}
	var b bytes.Buffer
	if _, err := p.Blob(context.Background(), image.Digest([]byte("nothing")), &b, 100); !errors.Is(err, registry.ErrNotFound) {
		t.Errorf("got %v", err)
	}
}

// liar is a child that answers what it's told to, whatever was asked, writing file into dir.
type liar struct {
	dir  string
	resp func(req fetch.Request) fetch.Response
}

func (l liar) proxy(t *testing.T) *fetch.Proxy {
	toChild, fromManager := io.Pipe()
	toManager, fromChild := io.Pipe()
	go func() {
		dec := json.NewDecoder(bufio.NewReader(toChild))
		enc := json.NewEncoder(fromChild)
		for {
			var req fetch.Request
			if dec.Decode(&req) != nil {
				return
			}
			enc.Encode(l.resp(req))
		}
	}()
	t.Cleanup(func() { fromManager.Close(); fromChild.Close() })
	root, _ := os.OpenRoot(l.dir)
	t.Cleanup(func() { root.Close() })
	return fetch.NewProxy(fromManager, toManager, root)
}

func blobLiar(t *testing.T, content []byte) (*fetch.Proxy, string) {
	dir := t.TempDir()
	return liar{dir: dir, resp: func(fetch.Request) fetch.Response {
		os.WriteFile(filepath.Join(dir, "blob-1"), content, 0o600)
		return fetch.Response{File: "blob-1", Size: int64(len(content))}
	}}.proxy(t), dir
}

// A child that writes other bytes than the digest asked for is refused before a byte reaches the
// pull, and its file is removed.
func TestWrongBlobIsRefusedBeforeTheWriter(t *testing.T) {
	good := []byte("the real layer")
	p, dir := blobLiar(t, []byte("something else"))
	var w bytes.Buffer
	_, err := p.Blob(context.Background(), image.Digest(good), &w, 1000)
	if err == nil || !strings.Contains(err.Error(), "from the fetcher is") {
		t.Fatalf("got %v", err)
	}
	if w.Len() != 0 {
		t.Error("a wrong blob's bytes reached the writer")
	}
	if _, err := os.Stat(filepath.Join(dir, "blob-1")); err == nil {
		t.Error("the wrong blob was left in staging")
	}
	// The control: the right bytes pass.
	p, _ = blobLiar(t, good)
	w.Reset()
	if _, err := p.Blob(context.Background(), image.Digest(good), &w, 1000); err != nil || w.String() != string(good) {
		t.Errorf("the right blob: %v %q", err, w.String())
	}
}

func TestOverMaxBlobIsRefused(t *testing.T) {
	b := []byte("0123456789")
	p, _ := blobLiar(t, b)
	var w bytes.Buffer
	if _, err := p.Blob(context.Background(), image.Digest(b), &w, 9); err == nil || w.Len() != 0 {
		t.Errorf("an oversized blob: %v, %d bytes written", err, w.Len())
	}
	p, _ = blobLiar(t, b)
	if _, err := p.Blob(context.Background(), image.Digest(b), &w, 10); err != nil {
		t.Errorf("the control: %v", err)
	}
}

// A child naming a file outside its staging directory, or a link, is refused.
func TestBlobFileMustBeTheChildsOwn(t *testing.T) {
	secret := []byte("root's file")
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, secret, 0o600)
	for _, name := range []string{"../secret", outside, "..", ""} {
		dir := t.TempDir()
		p := liar{dir: dir, resp: func(fetch.Request) fetch.Response { return fetch.Response{File: name} }}.proxy(t)
		var w bytes.Buffer
		if _, err := p.Blob(context.Background(), image.Digest(secret), &w, 1000); err == nil || w.Len() != 0 {
			t.Errorf("%q: %v", name, err)
		}
	}
	dir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "blob-1")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	p := liar{dir: dir, resp: func(fetch.Request) fetch.Response { return fetch.Response{File: "blob-1"} }}.proxy(t)
	var w bytes.Buffer
	if _, err := p.Blob(context.Background(), image.Digest(secret), &w, 1000); err == nil || w.Len() != 0 {
		t.Errorf("a symlink out: %v", err)
	}
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		if err := os.Link(outside, filepath.Join(dir, "blob-1")); err == nil {
			p := liar{dir: dir, resp: func(fetch.Request) fetch.Response { return fetch.Response{File: "blob-1"} }}.proxy(t)
			if _, err := p.Blob(context.Background(), image.Digest(secret), &w, 1000); err == nil || w.Len() != 0 {
				t.Errorf("a hardlink in: %v", err)
			}
		}
	}
}

// A manifest by digest must be that digest, and a tag's digest is the manager's own.
func TestManifestDigestIsTheManagers(t *testing.T) {
	r, _ := repo()
	man := r.blobs[r.tags["1.0"]]
	other := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + strings.Repeat("0", 64) + `","size":2},"layers":[]}`)
	p := liar{dir: t.TempDir(), resp: func(fetch.Request) fetch.Response {
		return fetch.Response{Body: other, MediaType: image.OCIManifest}
	}}.proxy(t)
	if _, _, _, err := p.Manifest(context.Background(), image.Digest(man)); err == nil {
		t.Error("another manifest under the asked-for digest was taken")
	}
	p = liar{dir: t.TempDir(), resp: func(fetch.Request) fetch.Response {
		return fetch.Response{Body: other, MediaType: image.OCIManifest, Digest: image.Digest(man)}
	}}.proxy(t)
	if _, _, _, err := p.Manifest(context.Background(), "1.0"); err == nil {
		t.Error("a tag's manifest under a digest that isn't its content was taken")
	}
	// The control: an honest answer by tag, its digest computed here.
	p = liar{dir: t.TempDir(), resp: func(fetch.Request) fetch.Response {
		return fetch.Response{Body: man, MediaType: image.OCIManifest}
	}}.proxy(t)
	_, _, dg, err := p.Manifest(context.Background(), "1.0")
	if err != nil || dg != image.Digest(man) {
		t.Errorf("%v %s", err, dg)
	}
}

func TestClientRefusesBadInput(t *testing.T) {
	if _, err := fetch.Client(fetch.RegistryArgs{Host: "registry.example.org", CA: "not pem"}); err == nil {
		t.Error("a CA that isn't PEM was taken")
	}
	c, err := fetch.Client(fetch.RegistryArgs{Host: "registry.example.org", Password: "cGFzcw=="})
	if err != nil || string(c.Password) != "pass" {
		t.Errorf("%v", err)
	}
}

func TestTheChildIsNeverRoot(t *testing.T) {
	if _, _, err := fetch.Account("991", "991"); err != nil {
		t.Errorf("the control: %v", err)
	}
	for _, ids := range [][2]string{{"0", "991"}, {"991", "0"}, {"1000", "1000"}, {"x", "991"}} {
		if _, _, err := fetch.Account(ids[0], ids[1]); err == nil {
			t.Errorf("uid %s gid %s was taken", ids[0], ids[1])
		}
	}
	if err := fetch.NotRoot(991, 991, 991, 991); err != nil {
		t.Errorf("the control: %v", err)
	}
	for i := 0; i < 4; i++ {
		ids := []int{991, 991, 991, 991}
		ids[i] = 0
		if fetch.NotRoot(ids[0], ids[1], ids[2], ids[3]) == nil {
			t.Errorf("ids %v were taken", ids)
		}
	}
}

// A registry's redirect may go to a public https address only. The control is the redirect
// to the registry's own https host, which is followed. The refused ones are plain http, and
// loopback, private, link-local and unique-local addresses as IPv4 and as IPv6, and a name that
// resolves to loopback.
func TestRedirectsStayOnPublicHTTPS(t *testing.T) {
	var target string
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			io.WriteString(w, "fine")
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer srv.Close()
	pemCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	u, _ := url.Parse(srv.URL)
	c, err := fetch.Client(fetch.RegistryArgs{Host: u.Host, CA: pemCA})
	if err != nil {
		t.Fatal(err)
	}
	get := func(to string) error {
		target = to
		resp, err := c.HTTP.Get(srv.URL + "/redir")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(srv.URL + "/ok"); err != nil {
		t.Fatalf("the control, a redirect to the registry's own https host, was refused: %v", err)
	}
	for _, to := range []string{
		"http://" + u.Host + "/ok",
		"https://127.0.0.2/ok", "https://10.1.2.3/ok", "https://169.254.169.254/ok", "https://100.64.0.1/ok",
		"https://[::1]/ok", "https://[fd00::1]/ok", "https://[fe80::1]/ok", "https://[::ffff:10.0.0.1]/ok",
		"https://localhost:" + u.Port() + "/ok",
	} {
		if err := get(to); err == nil {
			t.Errorf("a redirect to %s was followed", to)
		}
	}
	if c.HTTP.Timeout != fetch.DefaultPullTimeout {
		t.Errorf("no pull-timeout sent: client timeout %v", c.HTTP.Timeout)
	}
	c2, _ := fetch.Client(fetch.RegistryArgs{Host: u.Host, Timeout: 42 * time.Second})
	if c2.HTTP.Timeout != 42*time.Second {
		t.Errorf("a row's pull-timeout was replaced: %v", c2.HTTP.Timeout)
	}
}

func TestBlockedAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"127.0.0.1": true, "10.0.0.1": true, "172.16.0.1": true, "192.168.1.1": true, "169.254.1.1": true, "100.64.0.1": true,
		"0.0.0.0": true, "224.0.0.1": true, "::1": true, "fd00::1": true, "fe80::1": true, "::": true, "ff02::1": true, "::ffff:127.0.0.1": true,
		"203.0.113.5": false, "198.51.100.7": false, "2001:db8::1": false, "100.63.0.1": false, "::ffff:203.0.113.5": false,
	} {
		if got := fetch.BlockedAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: blocked %v, want %v", a, got, want)
		}
	}
}

// The reserved blocks and the prefixes that carry an IPv4 address are refused, in both families;
// the documentation addresses stand for public hosts and are the controls.
func TestBlockedAddrReserved(t *testing.T) {
	for a, want := range map[string]bool{
		"198.18.0.1": true, "198.19.255.1": true, "192.0.0.9": true, "240.0.0.1": true, "255.255.255.255": true,
		"64:ff9b::10.0.0.1": true, "64:ff9b::c000:201": true, "64:ff9b:1::1": true, "2002:c000:204::1": true, "2001::1": true, "100::1": true,
		"198.20.0.1": false, "198.51.100.7": false, "203.0.113.5": false, "2001:db8:1::10": false, "2001:4860::1": false,
	} {
		if got := fetch.BlockedAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: blocked %v, want %v", a, got, want)
		}
	}
}

func TestOnBox(t *testing.T) {
	own := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.10/24"),  // the WAN address and its network
		netip.MustParsePrefix("2001:db8:1::1/64"), // an IPv6 LAN with global addresses
		netip.MustParsePrefix("0.0.0.0/0"),        // a prefix of length 0 must not match everything
	}
	for a, want := range map[string]bool{
		"203.0.113.10": true, "203.0.113.200": true, "2001:db8:1::10": true, "2001:db8:1:0:ffff::1": true, "::ffff:203.0.113.77": true,
		"198.51.100.7": false, "2001:db8:2::10": false, "203.0.114.1": false,
	} {
		if got := fetch.OnBox(netip.MustParseAddr(a), own); got != want {
			t.Errorf("%s: on box %v, want %v", a, got, want)
		}
	}
}

// A child that never answers does not hold a call past its context: the call returns with the
// pull's end, and the proxy is not used again. The control is a child that answers at once.
func TestCallEndsWithItsContext(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	silent := liar{dir: t.TempDir(), resp: func(fetch.Request) fetch.Response { <-block; return fetch.Response{} }}.proxy(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- silent.Check(ctx) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "did not answer") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call outlived its context")
	}
	if err := silent.Check(context.Background()); err == nil {
		t.Error("a child that missed its deadline was used again")
	}
	prompt := liar{dir: t.TempDir(), resp: func(fetch.Request) fetch.Response { return fetch.Response{} }}.proxy(t)
	if err := prompt.Check(context.Background()); err != nil {
		t.Fatalf("control: %v", err)
	}
}
