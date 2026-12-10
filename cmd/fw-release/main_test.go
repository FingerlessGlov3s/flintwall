package main

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/sign"
)

func must(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatalf("fw-release %s: %v", strings.Join(args, " "), err)
	}
	return out.String()
}

func writeTar(t *testing.T, path string) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range []tar.Header{
		{Name: "sbin/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)},
		{Name: "sbin/init", Typeflag: tar.TypeReg, Mode: 0o755, Size: 4, ModTime: time.Unix(1700000000, 0)},
	} {
		_ = tw.WriteHeader(&h)
		if h.Size > 0 {
			_, _ = tw.Write([]byte("init"))
		}
	}
	_ = tw.Close()
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

const fields = `product=flintwall
arch=x86_64
version=1.1.0
channel=testing
counter=2
released=2026-11-07T00:00:00Z
severity=bugfix
alpine=v3.24
kernel=6.18.60-0-lts
zfs=2.4.4
zbm-version=v3.1.0
zbm-zfs=2.4.0
zbm-sha256=abababababababababababababababababababababababababababababababab
pool-compat=openzfs-2.3-linux
schema=1
`

// The pipeline end to end: keys, a release, a box's check, a tampered copy refused, a rotated key
// carried by the file's own key chain, and an index.
func TestPipeline(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	must(t, "keygen", p("k1.sec"), p("k1.pub"))
	must(t, "keygen", p("k2.sec"), p("k2.pub"))
	must(t, "keygen", p("idx.sec"), p("idx.pub"))
	pub := func(n string) string {
		b, _ := os.ReadFile(p(n))
		k, err := sign.ParsePublicKey(string(b))
		if err != nil {
			t.Fatal(err)
		}
		return k.String()
	}
	list := "key=" + pub("k1.pub") + " roles=image,keychain channels=testing\nkey=" + pub("idx.pub") + " roles=index\n"
	_ = os.WriteFile(p("keys"), []byte(list), 0o644)
	_ = os.WriteFile(p("fields"), []byte(fields), 0o644)
	_ = os.WriteFile(p("notes"), []byte("What changed.\n"), 0o644)
	writeTar(t, p("rootfs.tar"))

	must(t, "pack", "-fields", p("fields"), "-rootfs", p("rootfs.tar"), "-key", p("k1.sec"), "-notes", p("notes"), "-o", p("a.fwi"))
	got := must(t, "verify", "-keys", p("keys"), p("a.fwi"))
	if !strings.Contains(got, "version=1.1.0") || !strings.Contains(got, "notes-sha256=") {
		t.Errorf("%s", got)
	}
	// A-810: a floor the release would refuse itself with, or a bugfix raising the floor to itself,
	// isn't packed; a floor carried forward is, as the control, and is said.
	for _, c := range []struct {
		floor string
		ok    bool
	}{{"1.2.0", false}, {"1.1.0", false}, {"1.0.5", true}} {
		_ = os.WriteFile(p("ffloor"), []byte(fields+"security-floor="+c.floor+"\n"), 0o644)
		_ = os.Remove(p("floor.fwi"))
		var out bytes.Buffer
		err := run([]string{"pack", "-fields", p("ffloor"), "-rootfs", p("rootfs.tar"), "-key", p("k1.sec"), "-o", p("floor.fwi")}, &out)
		if c.ok != (err == nil) || (c.ok && !strings.Contains(out.String(), "security floor 1.0.5")) {
			t.Errorf("floor %s: %v %s", c.floor, err, out.String())
		}
	}
	// Packing never replaces a file.
	if err := run([]string{"pack", "-fields", p("fields"), "-rootfs", p("rootfs.tar"), "-key", p("k1.sec"), "-o", p("a.fwi")}, &bytes.Buffer{}); err == nil {
		t.Error("pack replaced an existing file")
	}
	data, _ := os.ReadFile(p("a.fwi"))
	data[len(data)-5] ^= 1
	_ = os.WriteFile(p("bad.fwi"), data, 0o644)
	if err := run([]string{"verify", "-keys", p("keys"), p("bad.fwi")}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-PAYLOAD") {
		t.Errorf("a tampered payload: %v", err)
	}

	// Rotation: k2 added by a statement signed by k1 and k2, carried in the next release, signed by k2 alone.
	must(t, "statement", "add", "-seq", "1", "-key", p("k2.pub"), "-roles", "image,keychain", "-channels", "testing", "-name", "second", "-o", p("s1"))
	must(t, "statement", "sign", p("s1"), p("k1.sec"))
	must(t, "statement", "sign", p("s1"), p("k2.sec"))
	f2 := strings.Replace(strings.Replace(fields, "1.1.0", "1.2.0", 1), "counter=2", "counter=3", 1)
	_ = os.WriteFile(p("fields2"), []byte(f2), 0o644)
	must(t, "pack", "-fields", p("fields2"), "-rootfs", p("rootfs.tar"), "-key", p("k2.sec"), "-keychain", p("s1"), "-o", p("b.fwi"))
	if got := must(t, "verify", "-keys", p("keys"), p("b.fwi")); !strings.Contains(got, "(keychain 1)") {
		t.Errorf("signed by the chain's key: %s", got)
	}
	// The control: without the chain in the file, k2 is unknown.
	must(t, "pack", "-fields", p("fields2"), "-rootfs", p("rootfs.tar"), "-key", p("k2.sec"), "-o", p("c.fwi"))
	if err := run([]string{"verify", "-keys", p("keys"), p("c.fwi")}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-KEY") {
		t.Errorf("no chain: %v", err)
	}

	if got := must(t, "inspect", p("bad.fwi")); !strings.Contains(got, "UNVERIFIED") || !strings.Contains(got, "version=1.1.0") {
		t.Errorf("inspect: %s", got)
	}
	if got := must(t, "minisig", p("a.fwi"), d); !strings.Contains(got, "minisign -Vm") {
		t.Errorf("minisig: %s", got)
	}

	if got := must(t, "index", "-version", "1", "-key", p("idx.sec"), "-o", d, "-keys", p("keys"), p("a.fwi")); !strings.Contains(got, "1 releases") {
		t.Errorf("index: %s", got)
	}
	idx, _ := os.ReadFile(p("index.json"))
	if !strings.Contains(string(idx), `"file": "a.fwi"`) || !strings.Contains(string(idx), `"notes": "a.notes"`) || !strings.Contains(string(idx), `"notes-size": 14`) {
		t.Errorf("%s", idx)
	}
	// The notes file must be the one the release was signed with, and be there: either failing
	// stops the index (the control is the index above).
	_ = os.WriteFile(p("a.notes"), []byte("Other words.\n"), 0o644)
	if err := run([]string{"index", "-version", "2", "-key", p("idx.sec"), "-o", d, "-keys", p("keys"), p("a.fwi")}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "notes") {
		t.Errorf("an index listed notes that are not the release's: %v", err)
	}
	_ = os.Remove(p("a.notes"))
	if err := run([]string{"index", "-version", "2", "-key", p("idx.sec"), "-o", d, "-keys", p("keys"), p("a.fwi")}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "notes") {
		t.Errorf("an index listed notes with no file: %v", err)
	}
	_ = os.WriteFile(p("a.notes"), []byte("What changed.\n"), 0o644)
	// The index refuses a release a box would refuse.
	if err := run([]string{"index", "-version", "3", "-key", p("idx.sec"), "-o", d, "-keys", p("keys"), p("c.fwi")}, &bytes.Buffer{}); err == nil {
		t.Error("the index listed a release signed by a key boxes don't trust")
	}
}

// The index lists only what a box would take. Without -keys nothing is signed; a payload
// that doesn't match its manifest is refused; and an index that has already expired is not made. The
// control is the same release with its keys, intact, and an -issued that leaves it time.
func TestIndexSignsOnlyWhatWasChecked(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	must(t, "keygen", p("k1.sec"), p("k1.pub"))
	must(t, "keygen", p("idx.sec"), p("idx.pub"))
	pub := func(n string) string {
		b, _ := os.ReadFile(p(n))
		k, err := sign.ParsePublicKey(string(b))
		if err != nil {
			t.Fatal(err)
		}
		return k.String()
	}
	_ = os.WriteFile(p("keys"), []byte("key="+pub("k1.pub")+" roles=image,keychain channels=testing\nkey="+pub("idx.pub")+" roles=index\n"), 0o644)
	_ = os.WriteFile(p("fields"), []byte(fields), 0o644)
	writeTar(t, p("rootfs.tar"))
	must(t, "pack", "-fields", p("fields"), "-rootfs", p("rootfs.tar"), "-key", p("k1.sec"), "-o", p("a.fwi"))
	idx := func(extra ...string) error {
		a := append([]string{"index", "-version", "1", "-key", p("idx.sec"), "-o", d}, extra...)
		return run(a, &bytes.Buffer{})
	}
	if err := idx("-keys", p("keys"), p("a.fwi")); err != nil {
		t.Fatalf("control: %v", err)
	}
	if err := idx(p("a.fwi")); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Errorf("an index with no key list was made: %v", err)
	}
	// the payload changed after signing: the signature still holds, the payload no longer matches
	b, _ := os.ReadFile(p("a.fwi"))
	b[len(b)-1] ^= 0xff
	_ = os.WriteFile(p("bad.fwi"), b, 0o644)
	if err := idx("-keys", p("keys"), p("bad.fwi")); err == nil || !strings.Contains(err.Error(), "E-UPDATE-PAYLOAD") {
		t.Errorf("a release with a damaged payload was listed: %v", err)
	}
	// issued so long ago that it has expired
	if err := idx("-issued", "2020-01-01T00:00:00Z", "-keys", p("keys"), p("a.fwi")); err == nil || !strings.Contains(err.Error(), "expires") {
		t.Errorf("an expired index was made: %v", err)
	}
	if err := idx("-issued", time.Now().Add(-24*time.Hour).UTC().Format(time.RFC3339), "-keys", p("keys"), p("a.fwi")); err != nil {
		t.Errorf("control: an index issued yesterday: %v", err)
	}
}

// Inspect is for files that were refused, so what it prints is the file's own words: a
// control character in the manifest is written escaped, not sent to the terminal. The control is the
// ordinary text, which still reads.
func TestInspectEscapesWhatItPrints(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	must(t, "keygen", p("k1.sec"), p("k1.pub"))
	_ = os.WriteFile(p("fields"), []byte(fields), 0o644)
	writeTar(t, p("rootfs.tar"))
	must(t, "pack", "-fields", p("fields"), "-rootfs", p("rootfs.tar"), "-key", p("k1.sec"), "-o", p("a.fwi"))
	b, _ := os.ReadFile(p("a.fwi"))
	// a line only the manifest block has, not the slots' trusted comments
	at := bytes.LastIndex(b, []byte("payload-sha256="))
	if at < 0 {
		t.Fatal("no payload line in the manifest")
	}
	// an escape sequence that clears the line, and a right-to-left override, over the start of the payload line
	copy(b[at:], "\x1b[2K\x1b[1A\u202e")
	_ = os.WriteFile(p("evil.fwi"), b, 0o644)
	got := must(t, "inspect", p("evil.fwi"))
	if strings.ContainsAny(got, "\x1b\u202e") {
		t.Errorf("inspect wrote a control character:\n%q", got)
	}
	if !strings.Contains(got, `\x1b[2K`) || !strings.Contains(got, `\u202e`) {
		t.Errorf("the escapes aren't shown:\n%s", got)
	}
	if ok := must(t, "inspect", p("a.fwi")); !strings.Contains(ok, "version=1.1.0") || !strings.Contains(ok, "UNVERIFIED") {
		t.Errorf("control: %s", ok)
	}
}
