// Package component reads the containers component's bundle: a tar whose first member is a signed
// index of every other member, and whose second is the index's signature. The signature is checked
// before anything else is read, the index names the component, its version and the control-plane
// versions it fits, and a member that isn't in the index, or doesn't match it, fails the bundle, so
// nothing an attacker adds is ever written. This is the only container code the base image holds.
package component

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	indexName  = "INDEX"
	sigName    = "INDEX.minisig"
	indexMagic = "flintwall-component-index 1"
	// Name is the containers component's.
	Name = "containers"
	// Arch is the box's.
	Arch       = "x86_64"
	maxIndex   = 64 << 10
	maxSig     = 4 << 10
	maxMembers = 64
	// MaxBundle bounds a bundle.
	MaxBundle = 256 << 20
)

// Files the component must hold.
var Required = []string{"bin/flintwall-ctr", "bin/crun", "share/seccomp.json"}

// Entry is one file.
type Entry struct {
	Path string
	Size int64
	Mode int64
	Hash string
}

// Index is the signed list.
type Index struct {
	Name, Version, Arch string
	// MinCore and MaxCore bound the control-plane versions it fits, inclusive.
	MinCore, MaxCore string
	Entries          []Entry
	SignedBy         string // the key id, hex
}

var (
	memberRE  = regexp.MustCompile(`^(bin|share)/[a-z0-9][a-z0-9._-]{0,63}$`)
	hashRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionRE = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$`)
)

// Encode writes an index's text, for the build.
func (ix Index) Encode() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s\nname %s\nversion %s\narch %s\ncore %s %s\n", indexMagic, ix.Name, ix.Version, ix.Arch, ix.MinCore, ix.MaxCore)
	for _, e := range ix.Entries {
		fmt.Fprintf(&b, "file %s %d %04o %s\n", e.Hash, e.Size, e.Mode, e.Path)
	}
	return b.Bytes()
}

// ParseIndex reads an index, strictly, though only ever after its signature has passed.
func ParseIndex(data []byte) (Index, error) {
	var ix Index
	sc := bufio.NewScanner(bytes.NewReader(data))
	line := 0
	seen := map[string]bool{}
	for sc.Scan() {
		t := sc.Text()
		line++
		k, v, _ := strings.Cut(t, " ")
		switch {
		case line == 1:
			if t != indexMagic {
				return ix, fmt.Errorf("not a component index: %q", t)
			}
		case line == 2 && k == "name":
			ix.Name = v
		case line == 3 && k == "version" && versionRE.MatchString(v):
			ix.Version = v
		case line == 4 && k == "arch":
			ix.Arch = v
		case line == 5 && k == "core":
			lo, hi, ok := strings.Cut(v, " ")
			if !ok || !versionRE.MatchString(lo) || !versionRE.MatchString(hi) || Compare(lo, hi) > 0 {
				return ix, fmt.Errorf("index line %d: a bad control-plane range", line)
			}
			ix.MinCore, ix.MaxCore = lo, hi
		case line > 5 && k == "file":
			f := strings.SplitN(v, " ", 4)
			if len(f) != 4 || !hashRE.MatchString(f[0]) || !memberRE.MatchString(f[3]) || seen[f[3]] {
				return ix, fmt.Errorf("index line %d: a bad file", line)
			}
			size, err1 := strconv.ParseInt(f[1], 10, 64)
			mode, err2 := strconv.ParseInt(f[2], 8, 64)
			if err1 != nil || err2 != nil || size < 0 || size > MaxBundle || (mode != 0o644 && mode != 0o755) {
				return ix, fmt.Errorf("index line %d: a bad size or mode", line)
			}
			seen[f[3]] = true
			ix.Entries = append(ix.Entries, Entry{Path: f[3], Size: size, Mode: mode, Hash: f[0]})
		default:
			return ix, fmt.Errorf("index line %d: %q", line, t)
		}
	}
	if line < 5 || ix.Version == "" {
		return ix, errors.New("a short index")
	}
	if ix.Name != Name {
		return ix, fmt.Errorf("the bundle is %q, not the containers component", ix.Name)
	}
	if ix.Arch != Arch {
		return ix, fmt.Errorf("the bundle is for %s", ix.Arch)
	}
	for _, r := range Required {
		if !seen[r] {
			return ix, fmt.Errorf("the bundle has no %s", r)
		}
	}
	return ix, nil
}

// Compare orders versions x.y.z.
func Compare(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3 && i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Fits says whether the component fits a control-plane version.
func (ix Index) Fits(core string) bool {
	return Compare(core, ix.MinCore) >= 0 && Compare(core, ix.MaxCore) <= 0
}

// Verifier checks an index's detached signature and says which key made it. Minisign is this
// package's own, over the image's component keys. At merge, M9's internal/update/sign gives one over
// its trust store (A-690), and nothing else here changes: the bundle's walk only ever asks this.
type Verifier interface {
	VerifyIndex(index, sig []byte) (signedBy string, err error)
}

// Minisign is a Verifier over minisign public keys.
type Minisign []PublicKey

// VerifyIndex checks sig over index against the keys.
func (m Minisign) VerifyIndex(index, sig []byte) (string, error) {
	k, _, err := VerifyMinisig(index, sig, m)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%X", k.ID), nil
}

// Verify reads a bundle: the signature first, then the index, then every member against it. It
// writes nothing. A bundle whose control-plane range doesn't include core is refused.
func Verify(ra io.ReaderAt, size int64, v Verifier, core string) (Index, error) {
	return walk(ra, size, v, core, nil)
}

// Extract verifies a bundle and writes its files into dst, each checked again as it's written.
func Extract(ra io.ReaderAt, size int64, v Verifier, core string, dst *os.Root) (Index, error) {
	return walk(ra, size, v, core, dst)
}

// counted counts what's been read through it.
type counted struct {
	r io.Reader
	n int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func walk(ra io.ReaderAt, size int64, v Verifier, core string, dst *os.Root) (Index, error) {
	if size > MaxBundle {
		return Index{}, errors.New("a bundle over 256 MiB")
	}
	sec := &counted{r: io.NewSectionReader(ra, 0, size)}
	tr := tar.NewReader(sec)
	read := func(want string, max int64) ([]byte, error) {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("no %s: %w", want, err)
		}
		if h.Name != want || h.Typeflag != tar.TypeReg || h.Size > max {
			return nil, fmt.Errorf("the bundle's member is %q, not %s", h.Name, want)
		}
		return io.ReadAll(io.LimitReader(tr, h.Size))
	}
	idx, err := read(indexName, maxIndex)
	if err != nil {
		return Index{}, err
	}
	sig, err := read(sigName, maxSig)
	if err != nil {
		return Index{}, err
	}
	if v == nil {
		return Index{}, errors.New("signature: no verifier")
	}
	signedBy, err := v.VerifyIndex(idx, sig)
	if err != nil {
		return Index{}, fmt.Errorf("signature: %w", err)
	}
	ix, err := ParseIndex(idx)
	if err != nil {
		return ix, err
	}
	ix.SignedBy = signedBy
	if !ix.Fits(core) {
		return ix, fmt.Errorf("component %s fits control planes %s to %s, and this is %s", ix.Version, ix.MinCore, ix.MaxCore, core)
	}
	want := map[string]Entry{}
	for _, e := range ix.Entries {
		want[e.Path] = e
	}
	got := map[string]bool{}
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ix, err
		}
		if n > maxMembers {
			return ix, errors.New("too many members")
		}
		e, ok := want[h.Name]
		if !ok || h.Typeflag != tar.TypeReg || h.Size != e.Size || got[h.Name] {
			return ix, fmt.Errorf("member %q isn't in the index, or doesn't match it", h.Name)
		}
		got[h.Name] = true
		hs := sha256.New()
		var w io.Writer = hs
		var f *os.File
		if dst != nil {
			dir := e.Path[:strings.LastIndex(e.Path, "/")]
			if err := dst.MkdirAll(dir, 0o755); err != nil {
				return ix, err
			}
			if f, err = dst.OpenFile(e.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(e.Mode)); err != nil {
				return ix, err
			}
			w = io.MultiWriter(hs, f)
		}
		_, err = io.Copy(w, io.LimitReader(tr, e.Size))
		if f != nil {
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			return ix, err
		}
		if hex.EncodeToString(hs.Sum(nil)) != e.Hash {
			if dst != nil {
				dst.Remove(e.Path)
			}
			return ix, fmt.Errorf("member %s isn't what the index says", e.Path)
		}
	}
	for p := range want {
		if !got[p] {
			return ix, fmt.Errorf("the bundle has no %s, which its index lists", p)
		}
	}
	// After the archive's end there may be only the zero blocks that pad its last record: anything
	// else is data the signature doesn't cover, and a bundle carrying it isn't the one signed.
	if rest := size - sec.n; rest%512 != 0 {
		return ix, fmt.Errorf("%d bytes after the bundle's end", rest)
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := sec.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return ix, errors.New("data after the bundle's end")
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return ix, err
		}
	}
	return ix, nil
}

// Choose picks preferred if it's installed and fits core, which is how update and rollback choose,
// and otherwise the newest version that fits, as a boot environment's start does: a revert to an
// older release picks the component version that fits it (09-updates).
func Choose(installed []Index, core, preferred string) (Index, bool) {
	var fit []Index
	for _, ix := range installed {
		if ix.Fits(core) {
			if ix.Version == preferred {
				return ix, true
			}
			fit = append(fit, ix)
		}
	}
	if len(fit) == 0 {
		return Index{}, false
	}
	slices.SortFunc(fit, func(a, b Index) int { return Compare(b.Version, a.Version) })
	return fit[0], true
}
