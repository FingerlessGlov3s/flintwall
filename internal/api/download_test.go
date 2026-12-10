package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// fileMaker stands in for a subsystem with a file to give: its action answers a recon.File over a
// pattern of the size asked, read as the download is written.
type fileMaker struct{ opened int }

func (*fileMaker) Name() string                                      { return "filemaker" }
func (*fileMaker) DependsOn() []string                               { return nil }
func (*fileMaker) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (*fileMaker) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (*fileMaker) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (*fileMaker) Check(context.Context, []recon.Op) error           { return nil }
func (*fileMaker) Apply(context.Context, []recon.Op) error           { return nil }
func (*fileMaker) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (*fileMaker) ActionPaths() []string                             { return []string{"/test/files"} }

type pattern struct{ left int64 }

func (p *pattern) Read(b []byte) (int, error) {
	if p.left == 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(b)), p.left))
	for i := range b[:n] {
		b[i] = byte((p.left - int64(i)) % 251)
	}
	p.left -= int64(n)
	return n, nil
}
func (*pattern) Close() error { return nil }

func patternSum(n int64) string {
	h := sha256.New()
	io.Copy(h, &pattern{left: n})
	return hex.EncodeToString(h.Sum(nil))
}

func (m *fileMaker) Action(_ context.Context, _, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if name == "none" {
		return map[string]any{}, nil
	}
	n, _ := args["size"].(json.Number).Int64()
	return map[string]any{"file": &recon.File{Name: "a b/c.bin", Size: n, SHA256: patternSum(n), ContentType: "application/x-test",
		Open: func() (io.ReadCloser, error) { m.opened++; return &pattern{left: n}, nil }}}, nil
}

var filesObject = schema.Object{Path: "/test/files", Title: "Files", Kind: schema.Singleton, Help: "A test.", Actions: []schema.Action{
	{Name: "make", Scope: schema.ScopeObject, Result: schema.ResultFile, Needs: "read", ReadOnly: true, Help: "Makes a file.", Args: []schema.Field{{Name: "size", Type: schema.Int(0, 1<<40), Required: true, Help: "Bytes."}}},
	{Name: "none", Scope: schema.ScopeObject, Result: schema.ResultFile, Needs: "read", ReadOnly: true, Help: "Says it makes a file and does not."},
}}

// A file action answers a ticket, and the file is fetched from /rest/download as a stream with its
// length, hash and name in the headers; the same ticket is for the session that asked and no other
// (the control is the same ticket from its owner), it is used up after three starts, and a file action
// that made no file is a fault, not an empty download.
func TestDownloadRoute(t *testing.T) {
	fm := &fileMaker{}
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{&filesObject}, Subsystems: []recon.Subsystem{fm}})
	const size = 20<<20 + 12345 // more than the 16 MiB a request body may be, and not a round number
	r := b.call("POST", "/rest/test/files/action/make", map[string]any{"size": size}, hdr{"X-Test-User": "alice"})
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	f := r.json(t)["file"].(map[string]any)
	href := f["href"].(string)
	if !strings.HasPrefix(href, "/rest/download/") || f["name"] != "a_b_c.bin" || int64(f["size"].(float64)) != size || f["sha256"] != patternSum(size) {
		t.Fatalf("answer: %v", f)
	}
	if _, ok := f["data"]; ok {
		t.Error("the file's bytes are in the answer")
	}
	// Another user cannot fetch it (404, not 403: it is not theirs to know about).
	if o := b.call("GET", href, nil, hdr{"X-Test-User": "bob"}); o.status != 404 || !strings.Contains(string(o.body), "E-FILE-1") {
		t.Errorf("another user: %d %s", o.status, o.body)
	}
	if fm.opened != 0 {
		t.Error("the file was opened for someone it is not for")
	}
	// The owner gets every byte, with the headers.
	got := b.call("GET", href, nil, hdr{"X-Test-User": "alice"})
	if got.status != 200 || int64(len(got.body)) != size {
		t.Fatalf("the owner: %d, %d bytes", got.status, len(got.body))
	}
	sum := sha256.Sum256(got.body)
	if hex.EncodeToString(sum[:]) != f["sha256"] || got.header.Get("X-Content-SHA256") != f["sha256"] {
		t.Error("the bytes are not the file's")
	}
	if got.header.Get("Content-Disposition") != `attachment; filename="a_b_c.bin"` || got.header.Get("Cache-Control") != "no-store" || got.header.Get("Content-Type") != "application/x-test" {
		t.Errorf("headers: %v", got.header)
	}
	if !bytes.Equal(got.body[:100], func() []byte { p := &pattern{left: size}; x := make([]byte, 100); io.ReadFull(p, x); return x }()) {
		t.Error("the first bytes differ")
	}
	// Three starts, then it is used up.
	for i := 0; i < 2; i++ {
		if o := b.call("GET", href, nil, hdr{"X-Test-User": "alice"}); o.status != 200 {
			t.Fatalf("start %d: %d", i+2, o.status)
		}
	}
	if o := b.call("GET", href, nil, hdr{"X-Test-User": "alice"}); o.status != 404 {
		t.Errorf("a fourth start: %d", o.status)
	}
	// A ticket that was never made.
	if o := b.call("GET", "/rest/download/abc", nil, hdr{"X-Test-User": "alice"}); o.status != 404 {
		t.Errorf("a made-up ticket: %d", o.status)
	}
	// An action declared to make a file that makes none is a fault.
	if o := b.call("POST", "/rest/test/files/action/none", nil, hdr{"X-Test-User": "alice"}); o.status != 500 {
		t.Errorf("no file: %d %s", o.status, o.body)
	}
	// The download is in the audit log, with how it ended.
	if a := b.call("GET", "/rest/audit?limit=50", nil, hdr{"X-Test-User": "alice"}); !strings.Contains(string(a.body), "file.download") {
		t.Errorf("the audit log has no download: %s", a.body)
	}
}

// A body of 17 MiB is refused 413 with its own code, and one just under 16 MiB gets past the size check
// (the control: it fails as bad JSON, not as too big).
func TestBodyTooBig(t *testing.T) {
	b := newBox(t)
	big := `{"x":"` + strings.Repeat("a", 17<<20) + `"}`
	if r := b.call("POST", "/rest/test/link/action/bounce", big, nil); r.status != 413 || !strings.Contains(string(r.body), "E-BODY-2") {
		t.Errorf("17 MiB: %d %.200s", r.status, r.body)
	}
	ok := `{"x":"` + strings.Repeat("a", 15<<20) + `"}`
	if r := b.call("POST", "/rest/test/link/action/bounce", ok, nil); r.status == 413 {
		t.Errorf("15 MiB: %d", r.status)
	}
}
