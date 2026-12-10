package upload

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dir(t *testing.T) *Dir {
	d := &Dir{Path: filepath.Join(t.TempDir(), "up"), Quota: 102, Code: "E-TEST-1", Kinds: []Kind{
		{Ext: ".pkg", Max: 40, HeadMax: 4, Head: func(b []byte, final bool) (bool, error) {
			n := min(len(b), 4)
			if string(b[:n]) != "HEAD"[:n] {
				return false, errors.New("not a pkg")
			}
			return n == 4, nil
		}},
		{Ext: ".bin", Max: 90},
	}}
	return d
}

func files(t *testing.T, d *Dir) []string {
	ents, _ := os.ReadDir(d.Path)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// Each refusal of T-UPLOAD-1 (A-1881) with the upload that passes beside it.
func TestReceive(t *testing.T) {
	d := dir(t)
	body := []byte("HEADbody-of-the-file")
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])

	// A hash that isn't the file's: refused at done, the file deleted.
	if _, err := d.Receive(Chunk{Name: "a.pkg", Data: body, Done: true, SHA256: strings.Repeat("0", 64)}, nil); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("a hash mismatch: %v", err)
	}
	if len(files(t, d)) != 0 {
		t.Fatalf("a refused file is kept: %v", files(t, d))
	}
	// The positive control: two chunks, the hash checked.
	if out, err := d.Receive(Chunk{Name: "a.pkg", Data: body[:2]}, nil); err != nil || out["next-offset"] != int64(2) {
		t.Fatalf("first chunk: %v %v", out, err)
	}
	out, err := d.Receive(Chunk{Name: "a.pkg", Offset: 2, Data: body[2:], Done: true, SHA256: hexSum}, nil)
	if err != nil || out["sha256"] != hexSum {
		t.Fatalf("last chunk: %v %v", out, err)
	}
	if b, _ := os.ReadFile(filepath.Join(d.Path, "a.pkg")); string(b) != string(body) {
		t.Fatalf("the file holds %q", b)
	}

	// A bad header on the first bytes: refused, nothing kept.
	if _, err := d.Receive(Chunk{Name: "b.pkg", Data: []byte("HEXX")}, nil); err == nil || !strings.Contains(err.Error(), "E-TEST-1") {
		t.Fatalf("bad header: %v", err)
	}
	// Refused on its second byte too, when the first chunk was one byte.
	if _, err := d.Receive(Chunk{Name: "b.pkg", Data: []byte("H")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Receive(Chunk{Name: "b.pkg", Offset: 1, Data: []byte("X")}, nil); err == nil {
		t.Fatal("a header that goes wrong on the second chunk passes")
	}
	// A file that ends inside its header is refused at done.
	if _, err := d.Receive(Chunk{Name: "c.pkg", Data: []byte("HE"), Done: true}, nil); err == nil || !strings.Contains(err.Error(), "header") {
		t.Fatalf("a file that ends inside its header: %v", err)
	}
	// A header check given by the caller replaces the kind's.
	if _, err := d.Receive(Chunk{Name: "d.pkg", Data: []byte("HEADx"), Done: true}, func([]byte, bool) (bool, error) { return false, errors.New("caller says no") }); err == nil || !strings.Contains(err.Error(), "caller says no") {
		t.Fatalf("the caller's check: %v", err)
	}
	// Over the kind's size: refused, the partial file deleted.
	if _, err := d.Receive(Chunk{Name: "e.pkg", Data: []byte("HEAD" + strings.Repeat("x", 30))}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Receive(Chunk{Name: "e.pkg", Offset: 34, Data: []byte(strings.Repeat("x", 7))}, nil); err == nil || !strings.Contains(err.Error(), "over the 40") {
		t.Fatalf("oversize: %v", err)
	}
	// The control at the limit: 40 bytes exactly.
	if _, err := d.Receive(Chunk{Name: "e.pkg", Data: []byte("HEAD" + strings.Repeat("x", 36)), Done: true}, nil); err != nil {
		t.Fatalf("a file at the limit: %v", err)
	}
	// Over the directory's quota (60 held now, 102 the most): refused.
	if _, err := d.Receive(Chunk{Name: "f.bin", Data: []byte(strings.Repeat("y", 43))}, nil); err == nil || !strings.Contains(err.Error(), "remove-upload") {
		t.Fatalf("over quota: %v", err)
	}
	if _, err := d.Receive(Chunk{Name: "f.bin", Data: []byte(strings.Repeat("y", 40)), Done: true}, nil); err != nil {
		t.Fatalf("at the quota: %v", err)
	}
	// Names: the kind's ending, no path, no leading dot.
	for _, n := range []string{"x.exe", "../a.pkg", ".a.pkg", "a/b.pkg", ".pkg", ""} {
		if _, err := d.Receive(Chunk{Name: n, Data: []byte("HEAD")}, nil); err == nil {
			t.Errorf("name %q passes", n)
		}
	}
	// A wrong offset says where the file ends.
	if _, err := d.Receive(Chunk{Name: "g.bin", Data: []byte("z")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Receive(Chunk{Name: "g.bin", Offset: 5, Data: []byte("z")}, nil); err == nil || !strings.Contains(err.Error(), "send from offset 1") {
		t.Fatalf("wrong offset: %v", err)
	}
	// An empty chunk that isn't the last sends nothing.
	if _, err := d.Receive(Chunk{Name: "g.bin", Offset: 1}, nil); err == nil {
		t.Fatal("an empty chunk passes")
	}
	list := strings.Join(d.List(), "\n")
	if !strings.Contains(list, "g.bin: an upload in progress, 1 bytes") || !strings.Contains(list, "a.pkg: 20 bytes") {
		t.Fatalf("list: %s", list)
	}
	if _, err := d.Remove("g.bin"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Remove("g.bin"); err == nil {
		t.Fatal("removing what isn't there succeeds")
	}
	if _, err := d.Remove("../a.pkg"); err == nil {
		t.Fatal("a path is removed")
	}
	got := strings.Join(files(t, d), " ")
	if got != "a.pkg e.pkg f.bin" {
		t.Fatalf("left in the directory: %s", got)
	}
}

func TestChunkFrom(t *testing.T) {
	d := dir(t)
	c, err := d.ChunkFrom(map[string]any{"file": "a.pkg", "offset": int64(3), "data": base64.StdEncoding.EncodeToString([]byte("hi")), "done": true, "sha256": "ab"}, "file")
	if err != nil || c.Name != "a.pkg" || c.Offset != 3 || string(c.Data) != "hi" || !c.Done || c.SHA256 != "ab" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := d.ChunkFrom(map[string]any{"data": "!!"}, "file"); err == nil {
		t.Fatal("bad base64 passes")
	}
	if _, err := d.ChunkFrom(map[string]any{"offset": int64(-1)}, "file"); err == nil {
		t.Fatal("a negative offset passes")
	}
	big := base64.StdEncoding.EncodeToString(make([]byte, MaxChunk+3))
	if _, err := d.ChunkFrom(map[string]any{"data": big}, "file"); err == nil {
		t.Fatal("a chunk over the most passes")
	}
	if _, err := d.Receive(Chunk{Name: "a.pkg", Data: []byte("HEAD"), Done: true, SHA256: "AB"}, nil); err == nil {
		t.Fatal("a hash that isn't lower-case hex passes")
	}
}
