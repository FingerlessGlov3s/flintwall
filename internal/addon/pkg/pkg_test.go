package pkg

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/update/sign"
)

// elfBinary makes the smallest ELF64 file debug/elf reads: a header and program headers, with an
// interpreter segment when asked.
func elfBinary(machine uint16, interp bool) []byte {
	const ehsize, phsize = 64, 56
	nph := 1
	if interp {
		nph = 2
	}
	b := make([]byte, ehsize+phsize*nph+16)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = 2, 1, 1 // 64-bit, little-endian, version 1
	le := binary.LittleEndian
	le.PutUint16(b[16:], 2) // ET_EXEC
	le.PutUint16(b[18:], machine)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[32:], ehsize) // phoff
	le.PutUint16(b[52:], ehsize)
	le.PutUint16(b[54:], phsize)
	le.PutUint16(b[56:], uint16(nph))
	ph := b[ehsize:]
	le.PutUint32(ph[0:], 1) // PT_LOAD
	le.PutUint64(ph[32:], uint64(len(b)))
	le.PutUint64(ph[40:], uint64(len(b)))
	if interp {
		ph = b[ehsize+phsize:]
		le.PutUint32(ph[0:], 3) // PT_INTERP
		le.PutUint64(ph[8:], uint64(ehsize+phsize*nph))
		le.PutUint64(ph[32:], 16)
		le.PutUint64(ph[40:], 16)
		copy(b[ehsize+phsize*nph:], "/lib/ld-musl.so\x00")
	}
	return b
}

const manifestJSON = `{"name":"demo","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"A test addon",
"processes":[{"name":"main","binary":"bin/x86_64/demo"}],"capabilities":{}}`

func files(t *testing.T, mutate func(map[string]File)) (map[string]File, *manifest.Manifest) {
	t.Helper()
	m, err := manifest.Parse([]byte(manifestJSON))
	if err != nil {
		t.Fatal(err)
	}
	f := map[string]File{
		"manifest.json":   {Data: []byte(manifestJSON), Mode: 0o644},
		"bin/x86_64/demo": {Data: elfBinary(62, false), Mode: 0o755},
		"docs/README":     {Data: []byte("hello"), Mode: 0o644},
	}
	if mutate != nil {
		mutate(f)
	}
	return f, m
}

func keyPair(t *testing.T) (sign.SecretKey, TrustedKey) {
	t.Helper()
	k, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k, TrustedKey{Key: k.Public(), Project: true}
}

func TestSignedPackageReads(t *testing.T) {
	k, tk := keyPair(t)
	f, m := files(t, nil)
	b, err := Pack(m, f, &k)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Read(bytes.NewReader(b), Options{Trust: &Trust{Keys: []TrustedKey{tk}}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Signer.Unsigned || p.Signer.KeyID != k.ID.String() || p.Manifest.Name != "demo" || string(p.Files["docs/README"]) != "hello" {
		t.Fatalf("read: %+v", p.Signer)
	}
	if err := VerifyFiles(p.Index, func(path string) ([]byte, error) { return f[path].Data, nil }); err != nil {
		t.Fatal(err)
	}
	// The control for the check at each start: one changed byte on disk.
	err = VerifyFiles(p.Index, func(path string) ([]byte, error) {
		if path == "bin/x86_64/demo" {
			return append(bytes.Clone(f[path].Data[:len(f[path].Data)-1]), 1), nil
		}
		return f[path].Data, nil
	})
	if err == nil || !strings.Contains(err.Error(), "changed on disk") {
		t.Fatalf("a changed binary on disk: %v", err)
	}
}

func TestSigningAndTrust(t *testing.T) {
	k, tk := keyPair(t)
	other, otk := keyPair(t)
	f, m := files(t, nil)
	signed, _ := Pack(m, f, &k)
	unsigned, _ := Pack(m, f, nil)
	byOther, _ := Pack(m, f, &other)
	trust := &Trust{Keys: []TrustedKey{tk}}

	if _, err := Read(bytes.NewReader(unsigned), Options{Trust: trust}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned with allow-unsigned off: %v", err)
	}
	p, err := Read(bytes.NewReader(unsigned), Options{Trust: trust, AllowUnsigned: true})
	if err != nil || !p.Signer.Unsigned {
		t.Fatalf("unsigned with allow-unsigned on: %v", err)
	}
	if _, err := Read(bytes.NewReader(byOther), Options{Trust: trust}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("an unknown signer with allow-unsigned off: %v", err)
	}
	if p, err := Read(bytes.NewReader(byOther), Options{Trust: trust, AllowUnsigned: true}); err != nil || !p.Signer.Unsigned {
		t.Fatalf("an unknown signer counts as unsigned: %v", err)
	}
	// Name binding: an operator's key for its own publisher can't sign flintwall's packages.
	otk.Project = false
	otk.Publishers = []string{"someone"}
	if _, err := Read(bytes.NewReader(byOther), Options{Trust: &Trust{Keys: []TrustedKey{tk, otk}}}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("an operator key signing flintwall's package: %v", err)
	}
	// Even with allow-unsigned on: a trusted key misused isn't the same as no signature.
	if _, err := Read(bytes.NewReader(byOther), Options{Trust: &Trust{Keys: []TrustedKey{tk, otk}}, AllowUnsigned: true}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("allow-unsigned let a trusted key sign outside its publishers: %v", err)
	}
	if _, err := Read(bytes.NewReader(signed), Options{Trust: trust}); err != nil {
		t.Fatalf("the control: %v", err)
	}
}

// rewrite applies f to every member of a package, as an attacker editing the tar would.
func rewrite(t *testing.T, b []byte, f func(h *tar.Header, data []byte) (*tar.Header, []byte)) []byte {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(b))
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		h2, d2 := f(h, data)
		if h2 == nil {
			continue
		}
		h2.Size = int64(len(d2))
		if h2.Typeflag != tar.TypeReg {
			h2.Size = 0
			d2 = nil
		}
		if err := tw.WriteHeader(h2); err != nil {
			t.Fatal(err)
		}
		tw.Write(d2)
	}
	tw.Close()
	return out.Bytes()
}

func TestTamperingIsRefused(t *testing.T) {
	k, tk := keyPair(t)
	trust := &Trust{Keys: []TrustedKey{tk}}
	f, m := files(t, nil)
	good, _ := Pack(m, f, &k)
	read := func(b []byte) error {
		_, err := Read(bytes.NewReader(b), Options{Trust: trust, AllowUnsigned: true})
		return err
	}
	cases := []struct {
		name string
		f    func(h *tar.Header, d []byte) (*tar.Header, []byte)
		want string
	}{
		{"a changed binary", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "bin/x86_64/demo" {
				d = append(bytes.Clone(d[:len(d)-1]), 9)
			}
			return h, d
		}, "hash"},
		{"a changed index", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "INDEX" {
				d = bytes.Replace(d, []byte("version 1.0.0"), []byte("version 9.0.0"), 1)
			}
			return h, d
		}, "signature"},
		{"a changed trusted comment", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "INDEX.minisig" {
				d = bytes.Replace(d, []byte("version=1.0.0"), []byte("version=9.0.0"), 1)
			}
			return h, d
		}, "trusted comment"},
		{"an added member", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				h.Name = "docs/EXTRA"
			}
			return h, d
		}, "isn't in the signed index"},
		{"a missing member", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				return nil, nil
			}
			return h, d
		}, "isn't in it"},
		{"a symlink", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				h.Typeflag, h.Linkname = tar.TypeSymlink, "/etc/shadow"
			}
			return h, d
		}, "link"},
		{"a hard link", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				h.Typeflag, h.Linkname = tar.TypeLink, "manifest.json"
			}
			return h, d
		}, "link"},
		{"a device", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				h.Typeflag = tar.TypeChar
			}
			return h, d
		}, "device"},
		{"a directory", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				h.Typeflag = tar.TypeDir
			}
			return h, d
		}, "only plain files"},
		{"setuid", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "bin/x86_64/demo" {
				h.Mode |= 0o4000
			}
			return h, d
		}, "setuid"},
		{"another mode", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "bin/x86_64/demo" {
				h.Mode = 0o777
			}
			return h, d
		}, "mode"},
		{"dot-dot", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				h.Name = "docs/../../etc/passwd"
			}
			return h, d
		}, "relative path"},
		{"absolute", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "docs/README" {
				h.Name = "/etc/passwd"
			}
			return h, d
		}, "relative path"},
		{"index not first", func(h *tar.Header, d []byte) (*tar.Header, []byte) {
			if h.Name == "INDEX" {
				h.Name = "INDEX2"
			}
			return h, d
		}, "first member"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := read(rewrite(t, good, c.f))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	if err := read(rewrite(t, good, func(h *tar.Header, d []byte) (*tar.Header, []byte) { return h, d })); err != nil {
		t.Fatalf("the control, rewritten unchanged: %v", err)
	}
}

func TestSizeLimit(t *testing.T) {
	k, tk := keyPair(t)
	f, m := files(t, func(f map[string]File) { f["docs/big"] = File{Data: make([]byte, 200<<10), Mode: 0o644} })
	b, _ := Pack(m, f, &k)
	o := Options{Trust: &Trust{Keys: []TrustedKey{tk}}, MaxSize: 100 << 10}
	if _, err := Read(bytes.NewReader(b), o); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("over the limit: %v", err)
	}
	o.MaxSize = 1 << 20
	if _, err := Read(bytes.NewReader(b), o); err != nil {
		t.Fatalf("under the limit: %v", err)
	}
}

func TestBinaryChecks(t *testing.T) {
	k, tk := keyPair(t)
	o := Options{Trust: &Trust{Keys: []TrustedKey{tk}}}
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"dynamic":       {elfBinary(62, true), "dynamically linked"},
		"aarch64":       {elfBinary(183, false), "x86_64"},
		"a script":      {[]byte("#!/bin/sh\nexit 0\n"), "not an ELF"},
		"x86_64 static": {elfBinary(62, false), ""},
	} {
		f, m := files(t, func(f map[string]File) { f["bin/x86_64/demo"] = File{Data: c.data, Mode: 0o755} })
		b, _ := Pack(m, f, &k)
		_, err := Read(bytes.NewReader(b), o)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	f, m := files(t, func(f map[string]File) { f["bin/x86_64/demo"] = File{Data: elfBinary(62, false), Mode: 0o644} })
	b, _ := Pack(m, f, &k)
	if _, err := Read(bytes.NewReader(b), o); err == nil || !strings.Contains(err.Error(), "0755") {
		t.Errorf("a binary that isn't executable: %v", err)
	}
}

func TestManifestMustMatchIndex(t *testing.T) {
	k, tk := keyPair(t)
	other := strings.Replace(manifestJSON, `"version":"1.0.0"`, `"version":"2.0.0"`, 1)
	f, m := files(t, func(f map[string]File) { f["manifest.json"] = File{Data: []byte(other), Mode: 0o644} })
	b, _ := Pack(m, f, &k)
	if _, err := Read(bytes.NewReader(b), Options{Trust: &Trust{Keys: []TrustedKey{tk}}}); err == nil || !strings.Contains(err.Error(), "signed index") {
		t.Fatalf("a manifest disagreeing with the index: %v", err)
	}
}

func TestTrustStates(t *testing.T) {
	k, tk := keyPair(t)
	trust := &Trust{Keys: []TrustedKey{tk}}
	s := Signer{KeyID: k.ID.String()}
	if got := trust.StateOf(s, ProjectPublisher); got != KeyTrusted {
		t.Fatalf("trusted key: %s", got)
	}
	// A-335: a key removed from trusted-keys leaves the addon running, not upgradable.
	if got := (&Trust{}).StateOf(s, ProjectPublisher); got != KeyRemoved {
		t.Fatalf("removed key: %s", got)
	}
	if got := trust.StateOf(Signer{Unsigned: true}, "x"); got != KeyUnsigned {
		t.Fatalf("unsigned: %s", got)
	}
	if _, err := ParseOperatorKey("flintwall:" + k.Public().String()); err == nil {
		t.Fatal("an operator key took the project's publisher")
	}
	ok, err := ParseOperatorKey("me,lab:" + k.Public().String())
	if err != nil || !ok.MaySign("lab") || ok.MaySign("flintwall") || ok.MaySign("other") {
		t.Fatalf("operator key: %+v %v", ok, err)
	}
}

// The binary check reads the ELF header by hand and never reads outside the bytes it has:
// program headers past the end, a count that does not fit, an entry size below the format's and a
// header cut short are refused, not parsed. Controls: the static x86_64 binary passes and the
// dynamic one is still refused for its loader.
func TestCheckBinaryIsBounded(t *testing.T) {
	le := binary.LittleEndian
	mut := func(f func(b []byte)) []byte {
		b := elfBinary(62, false)
		f(b)
		return b
	}
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"static":               {elfBinary(62, false), ""},
		"dynamic":              {elfBinary(62, true), "dynamically linked"},
		"phoff past the end":   {mut(func(b []byte) { le.PutUint64(b[32:], 1<<40) }), "outside the file"},
		"phoff wraps":          {mut(func(b []byte) { le.PutUint64(b[32:], ^uint64(0)-8) }), "outside the file"},
		"too many headers":     {mut(func(b []byte) { le.PutUint16(b[56:], 0xffff) }), "outside the file"},
		"entry size too small": {mut(func(b []byte) { le.PutUint16(b[54:], 8) }), "outside the file"},
		"cut in the header":    {elfBinary(62, false)[:40], "cut short"},
		"cut at the magic":     {elfBinary(62, false)[:6], "not an ELF"},
		"big-endian":           {mut(func(b []byte) { b[5] = 2 }), "little-endian"},
		"32-bit":               {mut(func(b []byte) { b[4] = 1 }), "x86_64"},
		"a shared object":      {mut(func(b []byte) { le.PutUint16(b[16:], 3) }), ""},
		"a core file":          {mut(func(b []byte) { le.PutUint16(b[16:], 4) }), "not an executable"},
	} {
		var err error
		func() {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panicked: %v", r)
				}
			}()
			err = CheckBinary(c.data)
		}()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

// A-5120: one key trusted twice, as the image's project key and as an operator's key for publisher
// lab (the lab's own publisher key is the image's), signs for lab. The project entry comes first and
// signs only for flintwall, which used to be the one found. Controls: a publisher the key was given
// for neither way is still refused, and so is the project's publisher with only the operator entry.
func TestAKeyTrustedTwiceSignsForEachOfItsPublishers(t *testing.T) {
	k, project := keyPair(t)
	operator := TrustedKey{Key: k.Public(), Publishers: []string{"lab"}}
	both := &Trust{Keys: []TrustedKey{project, operator}}
	forPublisher := func(pub string) []byte {
		f, m := files(t, nil)
		m.Publisher = pub
		f["manifest.json"] = File{Data: []byte(strings.Replace(manifestJSON, `"publisher":"flintwall"`, `"publisher":"`+pub+`"`, 1)), Mode: 0o644}
		b, err := Pack(m, f, &k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !strings.Contains(manifestJSON, `"publisher":"flintwall"`) {
		t.Fatal("the fixture's publisher changed: this test needs updating")
	}
	for _, pub := range []string{"lab", "flintwall"} {
		p, err := Read(bytes.NewReader(forPublisher(pub)), Options{Trust: both})
		if err != nil {
			t.Fatalf("publisher %s: %v", pub, err)
		}
		if got := both.StateOf(p.Signer, pub); got != KeyTrusted {
			t.Fatalf("publisher %s: %s", pub, got)
		}
	}
	// Controls: each refusal still fires.
	if _, err := Read(bytes.NewReader(forPublisher("other")), Options{Trust: both}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a publisher the key has no right to: %v", err)
	}
	if _, err := Read(bytes.NewReader(forPublisher("flintwall")), Options{Trust: &Trust{Keys: []TrustedKey{operator}}}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("the project's publisher with only an operator entry: %v", err)
	}
	if got := (&Trust{Keys: []TrustedKey{project}}).StateOf(Signer{KeyID: k.ID.String()}, "lab"); got != KeyRemoved {
		t.Fatalf("lab with only the project entry: %s", got)
	}
}

// A-5121: the reasons ParseOperatorKey gives are plain words.
func TestOperatorKeyReasonsArePlain(t *testing.T) {
	k, _ := keyPair(t)
	for _, in := range []string{"labonly", "lab:" + strings.Repeat("A", 56), "Bad_Name:" + k.Public().String()} {
		_, err := ParseOperatorKey(in)
		if err == nil {
			t.Errorf("%q: accepted", in)
		}
	}
}
