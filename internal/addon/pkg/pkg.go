// Package pkg reads and writes an addon package, the .fwa file. It's a plain tar whose first
// member is INDEX, a list of every other member's SHA-256, size and mode, and whose second is
// INDEX.minisig, the index's signature. The signature is checked before anything else is read, and
// a member that isn't in the index, or doesn't match it, fails the whole package, so nothing an
// attacker adds is ever looked at (audit: "What the signature covers", "Unsafe archive members").
package pkg

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/update/sign"
)

const (
	indexName  = "INDEX"
	sigName    = "INDEX.minisig"
	indexMagic = "flintwall-addon-index 1"
	// Arch is the only architecture the box runs.
	Arch = "x86_64"
	// DefaultMaxSize is a package's limit unless the caller sets another (audit: 64 MiB).
	DefaultMaxSize = 64 << 20
	maxIndex       = 64 << 10
	maxSig         = 4 << 10
	maxMembers     = 512
)

// Entry is one member the index lists.
type Entry struct {
	Path string
	Size int64
	Mode int64 // 0644 or 0755
	Hash string
}

// Index is the signed list.
type Index struct {
	Name, Publisher, Version, Arch string
	Entries                        []Entry
}

var (
	memberRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){0,7}$`)
	hashRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Encode writes the index's text.
func (ix Index) Encode() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s\nname %s\npublisher %s\nversion %s\narch %s\n", indexMagic, ix.Name, ix.Publisher, ix.Version, ix.Arch)
	for _, e := range ix.Entries {
		fmt.Fprintf(&b, "file %s %d %04o %s\n", e.Hash, e.Size, e.Mode, e.Path)
	}
	return b.Bytes()
}

// ParseIndex reads an index. It's only called on bytes whose signature has passed, or that the
// operator allowed unsigned, and is strict all the same.
func ParseIndex(data []byte) (Index, error) {
	var ix Index
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), 4096)
	line := 0
	seen := map[string]bool{}
	for sc.Scan() {
		t := sc.Text()
		line++
		if line == 1 {
			if t != indexMagic {
				return ix, fmt.Errorf("index: not a Flintwall addon index, or another format version: %q", t)
			}
			continue
		}
		k, v, _ := strings.Cut(t, " ")
		switch {
		case line == 2 && k == "name":
			ix.Name = v
		case line == 3 && k == "publisher":
			ix.Publisher = v
		case line == 4 && k == "version":
			ix.Version = v
		case line == 5 && k == "arch":
			ix.Arch = v
		case line > 5 && k == "file":
			f := strings.SplitN(v, " ", 4)
			if len(f) != 4 || !hashRE.MatchString(f[0]) {
				return ix, fmt.Errorf("index line %d: file <sha256> <size> <mode> <path>", line)
			}
			size, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || size < 0 {
				return ix, fmt.Errorf("index line %d: bad size", line)
			}
			mode, err := strconv.ParseInt(f[2], 8, 64)
			if err != nil || (mode != 0o644 && mode != 0o755) {
				return ix, fmt.Errorf("index line %d: mode must be 0644 or 0755", line)
			}
			if err := checkMemberPath(f[3]); err != nil {
				return ix, fmt.Errorf("index line %d: %w", line, err)
			}
			if seen[f[3]] {
				return ix, fmt.Errorf("index line %d: %s listed twice", line, f[3])
			}
			seen[f[3]] = true
			ix.Entries = append(ix.Entries, Entry{Path: f[3], Size: size, Mode: mode, Hash: f[0]})
		default:
			return ix, fmt.Errorf("index line %d: unexpected %q", line, k)
		}
	}
	if err := sc.Err(); err != nil {
		return ix, fmt.Errorf("index: %w", err)
	}
	if line < 5 {
		return ix, errors.New("index: name, publisher, version and arch are missing")
	}
	if len(ix.Entries) == 0 || len(ix.Entries) > maxMembers {
		return ix, fmt.Errorf("index: 1 to %d files", maxMembers)
	}
	return ix, nil
}

func checkMemberPath(p string) error {
	if p == indexName || p == sigName {
		return fmt.Errorf("%s is reserved", p)
	}
	if !memberRE.MatchString(p) || path.Clean(p) != p || strings.Contains(p, "..") {
		return fmt.Errorf("member %q: a relative path of plain names, with no .. or leading /", p)
	}
	return nil
}

// Comment is the trusted comment, which binds publisher, name, version and the index's hash into
// what's signed (audit: "What's bound into the signature").
func Comment(ix Index, indexBytes []byte) string {
	h := sha256.Sum256(indexBytes)
	return fmt.Sprintf("flintwall-addon publisher=%s name=%s version=%s index=%s", ix.Publisher, ix.Name, ix.Version, hex.EncodeToString(h[:]))
}

// Signer is who signed a package, as the host records it.
type Signer struct {
	KeyID string // empty for an unsigned package
	// KeyHash is the signing key's fingerprint: the id is whatever the key's maker chose, so two keys can
	// share one, and the key is known by this. Empty in a record made before it was kept.
	KeyHash  string
	Unsigned bool
	// Why says why a package counts as unsigned: no signature, or a key the box doesn't trust.
	Why string
}

// ApprovalHash is what an install's or upgrade's approve= must be: the capability list, and the
// package itself, by its signer (or that it's unsigned), publisher and its signed index's hash. So an
// approval is for one package, not for any with the same list: a package swapped in the upload
// directory between preview and approval isn't installed by it (A-797). The box
// and fw-addon verify both use this, so the hash an author is shown is the one the box asks for
// For a box that trusts the same key.
func (p *Package) ApprovalHash() string {
	h := sha256.New()
	fmt.Fprintf(h, "capabilities %s\n", p.Manifest.Capabilities.Hash())
	signer := "unsigned"
	if !p.Signer.Unsigned {
		signer = p.Signer.KeyID
	}
	ix := sha256.Sum256(p.IndexBytes)
	fmt.Fprintf(h, "signer %s\npublisher %s\nindex %s\n", signer, p.Index.Publisher, hex.EncodeToString(ix[:]))
	return hex.EncodeToString(h.Sum(nil))
}

// Package is a package that passed every check.
type Package struct {
	Index    Index
	Manifest *manifest.Manifest
	Signer   Signer
	// Files are the members' bytes, by path. The whole package is under its size limit, so this
	// is bounded.
	Files map[string][]byte
	// IndexBytes and Sig are kept so the host can check the files on disk against the index at
	// each start (audit: "Checked at each start").
	IndexBytes []byte
	Sig        string
}

// Options are what a read checks against.
type Options struct {
	Trust         *Trust
	AllowUnsigned bool
	MaxSize       int64
	// final is CheckHead's: there is no more of the file than it was given.
	final bool
}

// Errors a read can return, for callers that say which.
var (
	ErrUnsigned   = errors.New("the package isn't signed by a trusted key, and allow-unsigned is off")
	ErrNotAllowed = errors.New("the signing key may not sign for this publisher")
)

// Read checks a package from r. Nothing past the signature is parsed until the signature has
// passed, or the package is accepted unsigned.
func Read(r io.Reader, o Options) (*Package, error) {
	max := o.MaxSize
	if max <= 0 {
		max = DefaultMaxSize
	}
	lr := &io.LimitedReader{R: r, N: max + 1}
	tr := tar.NewReader(lr)

	ixBytes, err := member(tr, indexName, maxIndex)
	if err != nil {
		return nil, err
	}
	// The second member is the signature, or, in an unsigned package, the first file.
	h, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("package: after the index: %w", err)
	}
	var sigText string
	var pending *tar.Header
	if h.Name == sigName {
		b, err := readRegular(tr, h, maxSig)
		if err != nil {
			return nil, err
		}
		sigText = string(b)
	} else {
		pending = h
	}

	p := &Package{IndexBytes: ixBytes, Sig: sigText, Files: map[string][]byte{}}
	if err := p.checkSignature(o); err != nil {
		return nil, err
	}
	if p.Index, err = ParseIndex(ixBytes); err != nil {
		return nil, err
	}
	if !p.Signer.Unsigned {
		if err := p.checkComment(); err != nil {
			return nil, err
		}
		if err := p.allowed(o.Trust); err != nil {
			return nil, err
		}
	}
	if p.Index.Arch != Arch {
		return nil, fmt.Errorf("package is for %s, and this box is %s", p.Index.Arch, Arch)
	}
	want := map[string]Entry{}
	var total int64
	for _, e := range p.Index.Entries {
		want[e.Path] = e
		total += e.Size
	}
	if total > max {
		return nil, fmt.Errorf("package: its files add up to %d bytes, over the limit of %d", total, max)
	}
	for {
		if pending != nil {
			h, pending = pending, nil
		} else if h, err = tr.Next(); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("package: %w", err)
		}
		if lr.N <= 0 {
			return nil, fmt.Errorf("package: over the limit of %d bytes", max)
		}
		if err := checkMemberPath(h.Name); err != nil {
			return nil, fmt.Errorf("package: %w", err)
		}
		e, ok := want[h.Name]
		if !ok {
			if _, dup := p.Files[h.Name]; dup {
				return nil, fmt.Errorf("package: %s appears twice", h.Name)
			}
			return nil, fmt.Errorf("package: %s isn't in the signed index", h.Name)
		}
		b, err := readRegular(tr, h, e.Size)
		if err != nil {
			return nil, err
		}
		if int64(len(b)) != e.Size || h.Size != e.Size {
			return nil, fmt.Errorf("package: %s is %d bytes, the index says %d", h.Name, len(b), e.Size)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != e.Hash {
			return nil, fmt.Errorf("package: %s doesn't match its hash in the index", h.Name)
		}
		if h.Mode&0o7777 != e.Mode {
			return nil, fmt.Errorf("package: %s has mode %04o, the index says %04o", h.Name, h.Mode&0o7777, e.Mode)
		}
		p.Files[h.Name] = b
		delete(want, h.Name)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("package: over the limit of %d bytes", max)
	}
	if len(want) > 0 {
		var missing []string
		for k := range want {
			missing = append(missing, k)
		}
		slices.Sort(missing)
		return nil, fmt.Errorf("package: the index lists %s, which isn't in it", strings.Join(missing, ", "))
	}
	if err := p.checkManifest(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Package) checkSignature(o Options) error {
	if p.Sig == "" {
		if !o.AllowUnsigned {
			return ErrUnsigned
		}
		p.Signer = Signer{Unsigned: true, Why: "no signature"}
		return nil
	}
	s, err := sign.ParseMinisig(p.Sig)
	if err != nil {
		return fmt.Errorf("package: %w", err)
	}
	cands := o.Trust.FindAll(s.ID)
	if len(cands) == 0 {
		if !o.AllowUnsigned {
			return fmt.Errorf("%w: signed by key %s, which this box doesn't trust", ErrUnsigned, s.ID)
		}
		p.Signer = Signer{Unsigned: true, KeyID: s.ID.String(), Why: "signed by key " + s.ID.String() + ", which this box doesn't trust"}
		return nil
	}
	// A key the box trusts must sign correctly: a bad signature from a trusted key is tampering,
	// never treated as unsigned. Of several trusted keys with one id, the one whose signature checks
	// out is the signer.
	var verr error
	for _, k := range cands {
		if verr = k.Key.Verify(p.IndexBytes, s); verr == nil {
			p.Signer = Signer{KeyID: s.ID.String(), KeyHash: k.Key.Fingerprint()}
			return nil
		}
	}
	return fmt.Errorf("package: %w", verr)
}

func (p *Package) checkComment() error {
	s, _ := sign.ParseMinisig(p.Sig)
	if s.Trusted != Comment(p.Index, p.IndexBytes) {
		return fmt.Errorf("package: the signed comment %q doesn't match the index", s.Trusted)
	}
	return nil
}

// allowed checks the signer may sign for the package's publisher (audit: "Name binding").
func (p *Package) allowed(t *Trust) error {
	if p.Signer.Unsigned {
		return nil
	}
	if t.FindSigner(p.Signer, p.Index.Publisher) == nil {
		return fmt.Errorf("%w: key %s, publisher %s", ErrNotAllowed, p.Signer.KeyID, p.Index.Publisher)
	}
	return nil
}

func (p *Package) checkManifest() error {
	b, ok := p.Files["manifest.json"]
	if !ok {
		return errors.New("package: no manifest.json")
	}
	m, err := manifest.Parse(b)
	if err != nil {
		return err
	}
	if m.Name != p.Index.Name || m.Publisher != p.Index.Publisher || m.Version != p.Index.Version {
		return fmt.Errorf("package: the manifest says %s/%s %s, the signed index %s/%s %s",
			m.Publisher, m.Name, m.Version, p.Index.Publisher, p.Index.Name, p.Index.Version)
	}
	p.Manifest = m
	for _, pr := range m.Processes {
		bin, ok := p.Files[pr.Binary]
		if !ok {
			return fmt.Errorf("package: process %s's binary %s isn't in it", pr.Name, pr.Binary)
		}
		if mode := p.mode(pr.Binary); mode != 0o755 {
			return fmt.Errorf("package: %s must be mode 0755", pr.Binary)
		}
		if err := CheckBinary(bin); err != nil {
			return fmt.Errorf("package: %s: %w", pr.Binary, err)
		}
	}
	return nil
}

func (p *Package) mode(name string) int64 {
	for _, e := range p.Index.Entries {
		if e.Path == name {
			return e.Mode
		}
	}
	return 0
}

// CheckBinary refuses what wouldn't run in the sandbox: not ELF, another architecture, or
// dynamically linked, which would need a loader from a system the sandbox doesn't show
// (audit: "Binary checks").
func CheckBinary(b []byte) error {
	// Read by hand, with every offset checked against the bytes held: debug/elf says itself that it
	// may panic or allocate heavily on hostile input, and this runs in the core on an upload before
	// anyone approves it.
	if len(b) < 20 || string(b[:4]) != "\x7fELF" {
		return errors.New("not an ELF binary")
	}
	if b[5] != 1 {
		return errors.New("not a little-endian ELF binary, and this box is x86_64")
	}
	le := binary.LittleEndian
	machine := elf.Machine(le.Uint16(b[18:]))
	if elf.Class(b[4]) != elf.ELFCLASS64 || machine != elf.EM_X86_64 {
		return fmt.Errorf("built for %s %s, and this box is x86_64", elf.Class(b[4]), machine)
	}
	const ehsize, phsize = 64, 56
	if len(b) < ehsize {
		return errors.New("not an ELF binary: the header is cut short")
	}
	if t := elf.Type(le.Uint16(b[16:])); t != elf.ET_EXEC && t != elf.ET_DYN {
		return fmt.Errorf("not an executable: %s", t)
	}
	off, ent, n := le.Uint64(b[32:]), uint64(le.Uint16(b[54:])), uint64(le.Uint16(b[56:]))
	if n == 0 {
		return nil
	}
	if ent < phsize || off > uint64(len(b)) || n*ent > uint64(len(b))-off {
		return errors.New("not an ELF binary: its program headers are outside the file")
	}
	for i := uint64(0); i < n; i++ {
		if elf.ProgType(le.Uint32(b[off+i*ent:])) == elf.PT_INTERP {
			return errors.New("dynamically linked: it asks for a loader, so it must be built static (CGO_ENABLED=0)")
		}
	}
	return nil
}

func member(tr *tar.Reader, name string, max int64) ([]byte, error) {
	h, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("package: not a tar, or empty: %w", err)
	}
	if h.Name != name {
		return nil, fmt.Errorf("package: the first member must be %s, not %q", name, h.Name)
	}
	return readRegular(tr, h, max)
}

// readRegular reads one member, refusing anything but a plain file within its size.
func readRegular(tr *tar.Reader, h *tar.Header, max int64) ([]byte, error) {
	switch h.Typeflag {
	case tar.TypeReg:
	case tar.TypeSymlink, tar.TypeLink:
		return nil, fmt.Errorf("package: %s is a link, which a package can't hold", h.Name)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return nil, fmt.Errorf("package: %s is a device or pipe, which a package can't hold", h.Name)
	default:
		return nil, fmt.Errorf("package: %s is of tar type %q, and only plain files are allowed", h.Name, h.Typeflag)
	}
	if h.Name != indexName && h.Name != sigName {
		if err := checkMemberPath(h.Name); err != nil {
			return nil, fmt.Errorf("package: %w", err)
		}
	}
	if h.Mode&0o7000 != 0 {
		return nil, fmt.Errorf("package: %s has setuid, setgid or sticky bits", h.Name)
	}
	if h.Size < 0 || h.Size > max {
		return nil, fmt.Errorf("package: %s is %d bytes, over its limit of %d", h.Name, h.Size, max)
	}
	b, err := io.ReadAll(io.LimitReader(tr, max+1))
	if err != nil {
		return nil, fmt.Errorf("package: reading %s: %w", h.Name, err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("package: %s is over its limit of %d bytes", h.Name, max)
	}
	return b, nil
}

// Pack builds a package from files (path to bytes and mode). The index is made from them, sorted,
// and signed with key unless key is nil, which makes an unsigned package.
func Pack(m *manifest.Manifest, files map[string]File, key *sign.SecretKey) ([]byte, error) {
	ix := Index{Name: m.Name, Publisher: m.Publisher, Version: m.Version, Arch: Arch}
	names := make([]string, 0, len(files))
	for n := range files {
		if err := checkMemberPath(n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		f := files[n]
		sum := sha256.Sum256(f.Data)
		ix.Entries = append(ix.Entries, Entry{Path: n, Size: int64(len(f.Data)), Mode: f.Mode, Hash: hex.EncodeToString(sum[:])})
	}
	ixBytes := ix.Encode()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, mode int64, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := add(indexName, 0o644, ixBytes); err != nil {
		return nil, err
	}
	if key != nil {
		s, err := sign.Sign(*key, ixBytes, Comment(ix, ixBytes))
		if err != nil {
			return nil, err
		}
		if err := add(sigName, 0o644, []byte(s.Minisig("signature of an addon index"))); err != nil {
			return nil, err
		}
	}
	for _, n := range names {
		if err := add(n, files[n].Mode, files[n].Data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// File is one file to pack.
type File struct {
	Data []byte
	Mode int64
}

// VerifyFiles checks files read back from disk against the index, as the supervisor does before
// each start: the same set, sizes and hashes. A mismatch means the package changed after install.
func VerifyFiles(ix Index, read func(path string) ([]byte, error)) error {
	for _, e := range ix.Entries {
		b, err := read(e.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", e.Path, err)
		}
		sum := sha256.Sum256(b)
		if int64(len(b)) != e.Size || hex.EncodeToString(sum[:]) != e.Hash {
			return fmt.Errorf("%s doesn't match the signed index: the package changed on disk", e.Path)
		}
	}
	return nil
}
