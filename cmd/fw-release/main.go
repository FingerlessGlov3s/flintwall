// Command fw-release is the release pipeline's tool. It never runs on a box. It makes keys, packs
// and signs a boot environment's tar into a release file, writes key-chain statements and the
// release index, and checks a file the way a box does, or by hand with minisign.
//
//	fw-release keygen <secret-out> <public-out>
//	fw-release pack -fields <file> -rootfs <tar> -key <secret> [-key <secret>...] [-zbm <efi>] [-notes <file>] [-keychain <file>] -o <out.fwi>
//	fw-release verify -keys <list> [-operator <list>] [-keychain <file>] [-arch x86_64] <file.fwi>
//	fw-release inspect <file.fwi>            the header, unverified, for looking at a file that's refused
//	fw-release minisig <file.fwi> <dir>       the manifest and a .minisig per signature, for minisign -Vm
//	fw-release statement add|revoke -seq <n> -key <public> [-roles ...] [-channels ...] [-name ...] -o <file>
//	fw-release statement sign <file> <secret>
//	fw-release index -version <n> -key <index secret> -o <dir> [-issued <RFC 3339>] -keys <list> <file.fwi>...
//	fw-release schema-version                 the config schema this tree reads, for the build
//
// Secret keys are files fw-release keygen makes (package sign). Signing happens wherever A-341 says.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"crypto/sha256"
	"encoding/hex"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/payload"
	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trust"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fw-release:", err)
		os.Exit(1)
	}
}

const usage = "usage: fw-release keygen|pack|verify|inspect|minisig|statement|index ..."

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	a := args[1:]
	switch args[0] {
	case "keygen":
		return keygen(a)
	case "pack":
		return pack(a, out)
	case "verify":
		return verify(a, out)
	case "inspect":
		return inspect(a, out)
	case "minisig":
		return minisig(a, out)
	case "statement":
		return statement(a, out)
	case "index":
		return makeIndex(a, out)
	case "schema-version":
		// The config schema this tree's core reads, for the build's manifests.
		fmt.Fprintln(out, schema.Version)
		return nil
	}
	return errors.New(usage)
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func keygen(a []string) error {
	if len(a) != 2 {
		return errors.New("usage: fw-release keygen <secret-out> <public-out>")
	}
	k, err := sign.Generate()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(k.File()); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.WriteFile(a[1], []byte(k.Public().File()), 0o644)
}

func readSecret(path string) (sign.SecretKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return sign.SecretKey{}, err
	}
	return sign.ParseSecretKey(string(b))
}

func fileHash(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func readChain(path string) ([]trust.Statement, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return trust.ParseChain(string(b))
}

// pack builds the payload into a file beside the output, fills in what it measured, and signs.
func pack(a []string, out io.Writer) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fields := fs.String("fields", "", "the manifest's fields, key=value, from the build")
	rootfs := fs.String("rootfs", "", "the boot environment's tar")
	zbm := fs.String("zbm", "", "a boot menu EFI this release carries, to replace the menu at commit")
	notes := fs.String("notes", "", "release notes")
	chainFile := fs.String("keychain", "", "key-chain statements to carry")
	output := fs.String("o", "", "the release file to write")
	epoch := fs.Int64("epoch", 0, "SOURCE_DATE_EPOCH, for the release files' times")
	var keys multi
	fs.Var(&keys, "key", "a secret key to sign with, up to four")
	if err := fs.Parse(a); err != nil {
		return err
	}
	if *fields == "" || *rootfs == "" || *output == "" || len(keys) == 0 || fs.NArg() != 0 {
		return errors.New("usage: fw-release pack -fields <file> -rootfs <tar> -key <secret> -o <out.fwi>")
	}
	text, err := os.ReadFile(*fields)
	if err != nil {
		return err
	}
	var signers []sign.SecretKey
	for _, k := range keys {
		s, err := readSecret(k)
		if err != nil {
			return fmt.Errorf("%s: %w", k, err)
		}
		signers = append(signers, s)
	}
	chain, err := readChain(*chainFile)
	if err != nil {
		return err
	}
	var extras []payload.Extra
	var zbmHash string
	if *zbm != "" {
		b, err := os.ReadFile(*zbm)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		zbmHash = hex.EncodeToString(sum[:])
		extras = append(extras, payload.Extra{Name: "zfsbootmenu.efi", Data: b})
	}
	var notesHash string
	var notesData []byte
	if *notes != "" {
		b, err := os.ReadFile(*notes)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		notesHash = hex.EncodeToString(sum[:])
		notesData = b
		extras = append(extras, payload.Extra{Name: "notes", Data: b})
	}
	tarFile, err := os.Open(*rootfs)
	if err != nil {
		return err
	}
	defer tarFile.Close()
	tmp, err := os.CreateTemp(filepath.Dir(*output), ".payload-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	list, size, err := payload.Build(tmp, tarFile, extras, *epoch)
	if err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// The measured fields go in with placeholders for what Pack itself fills in, so the fields file
	// is checked as a manifest would be.
	measured := fmt.Sprintf("payload-size=1\npayload-sha256=%s\nkeychain-sha256=%s\nextracted-size=%d\n", strings.Repeat("0", 64), strings.Repeat("0", 64), size)
	if !bytes.Contains(append([]byte("\n"), text...), []byte("\nmanifest=")) {
		measured += "manifest=1\n"
	}
	if notesHash != "" {
		measured += "notes-sha256=" + notesHash + "\n"
	}
	if zbmHash != "" {
		measured += "zbm-sha256=" + zbmHash + "\nzbm-included=yes\n"
	}
	m, err := release.ParseManifest(append(bytes.TrimRight(text, "\n"), append([]byte("\n"), measured...)...))
	if err != nil {
		return fmt.Errorf("%s: %w", *fields, err)
	}
	f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if err := release.Pack(f, m, chain, tmp, signers); err != nil {
		f.Close()
		os.Remove(*output)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if notesData != nil && strings.HasSuffix(*output, ".fwi") {
		// The notes beside the release, where the release host serves them and `index` reads their
		// size from (A-2376).
		if err := os.WriteFile(notesPath(*output), notesData, 0o644); err != nil {
			return fmt.Errorf("the release is packed, but its notes file couldn't be written: %w", err)
		}
	}
	floor := m.SecurityFloor
	if floor == "" {
		floor = "none"
	}
	fmt.Fprintf(out, "%s: %s %s on %s, %s, security floor %s, counter %d, %d files, %d bytes extracted, payload %d bytes\n",
		*output, m.Product, m.Version, m.Channel, m.Severity, floor, m.Counter, len(list), size, m.PayloadSize)
	return nil
}

func loadSet(keysFile, operatorFile, chainFile string) (*trust.Set, error) {
	b, err := os.ReadFile(keysFile)
	if err != nil {
		return nil, err
	}
	keys, err := trust.ParseList(string(b), "image", trust.AllRoles)
	if err != nil {
		return nil, err
	}
	set := trust.New(keys)
	if chainFile != "" {
		chain, err := readChain(chainFile)
		if err != nil {
			return nil, err
		}
		if err := set.Walk(chain); err != nil {
			return nil, err
		}
	}
	if operatorFile != "" {
		b, err := os.ReadFile(operatorFile)
		if err != nil {
			return nil, err
		}
		ops, err := trust.ParseList(string(b), "operator", trust.OperatorRoles)
		if err != nil {
			return nil, err
		}
		if err := set.AddOperator(ops); err != nil {
			return nil, err
		}
	}
	return set, nil
}

func verify(a []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	keysFile := fs.String("keys", "", "the image's key list")
	operator := fs.String("operator", "", "operator keys")
	chainFile := fs.String("keychain", "", "key-chain statements the box already has")
	arch := fs.String("arch", "x86_64", "the box's architecture")
	if err := fs.Parse(a); err != nil {
		return err
	}
	if *keysFile == "" || fs.NArg() != 1 {
		return errors.New("usage: fw-release verify -keys <list> <file.fwi>")
	}
	set, err := loadSet(*keysFile, *operator, *chainFile)
	if err != nil {
		return err
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	h, err := release.Open(f, set)
	if err != nil {
		return err
	}
	if err := h.CheckArch(*arch); err != nil {
		return err
	}
	if err := h.Payload(f, st.Size()); err != nil {
		return err
	}
	fmt.Fprintf(out, "signed by %s (%s)\n", h.Signer.Public.ID, h.Signer.Source)
	if h.ChainErr != nil {
		fmt.Fprintf(out, "warning: the file's key chain stopped: %v\n", h.ChainErr)
	}
	_, err = out.Write(h.Manifest.Encode())
	return err
}

// inspect shows the fixed blocks with no trust at all, for a file that's refused.
func inspect(a []string, out io.Writer) error {
	if len(a) != 1 {
		return errors.New("usage: fw-release inspect <file.fwi>")
	}
	f, err := os.Open(a[0])
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, release.PayloadOffset)
	n, _ := io.ReadFull(f, head)
	fmt.Fprintln(out, "UNVERIFIED: nothing below has been checked")
	v, err := release.ReadFormat(head[:min(n, release.HeaderSize)])
	if err != nil {
		fmt.Fprintf(out, "format: %d %s\n", v, safeText(err.Error()))
	} else {
		fmt.Fprintf(out, "format: %d\n", v)
	}
	if n < release.PayloadOffset {
		return fmt.Errorf("the file is %d bytes, inside its fixed blocks", n)
	}
	for i := 0; i < release.SlotCount; i++ {
		s, err := sign.DecodeSlot(head[release.HeaderSize+i*sign.SlotSize : release.HeaderSize+(i+1)*sign.SlotSize])
		switch {
		case errors.Is(err, sign.ErrEmptySlot):
		case err != nil:
			fmt.Fprintf(out, "slot %d: %s\n", i+1, safeText(err.Error()))
		default:
			fmt.Fprintf(out, "slot %d: key %s, trusted comment %q\n", i+1, s.ID, s.Trusted)
		}
	}
	chain := bytes.TrimRight(head[release.KeychainOffset:release.ManifestOffset], "\x00")
	fmt.Fprintf(out, "key chain: %d bytes\n", len(chain))
	// The manifest is the file's own, unverified: each line is written quoted, so an escape sequence
	// in it can't clear the line above or forge output.
	for _, l := range strings.Split(string(bytes.TrimRight(head[release.ManifestOffset:], "\x00")), "\n") {
		fmt.Fprintln(out, safeText(l))
	}
	return nil
}

// safeText is text from a file nobody has checked, written so that it can't drive a terminal: quoted,
// with every control character, bidirectional mark and bad UTF-8 byte escaped.
func safeText(s string) string { return strconv.QuoteToGraphic(s) }

func minisig(a []string, out io.Writer) error {
	if len(a) != 2 {
		return errors.New("usage: fw-release minisig <file.fwi> <dir>")
	}
	f, err := os.Open(a[0])
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, release.PayloadOffset)
	if _, err := io.ReadFull(f, head); err != nil {
		return err
	}
	base := filepath.Join(a[1], strings.TrimSuffix(filepath.Base(a[0]), ".fwi")+".manifest")
	if err := os.WriteFile(base, head[release.ManifestOffset:], 0o644); err != nil {
		return err
	}
	for i := 0; i < release.SlotCount; i++ {
		s, err := sign.DecodeSlot(head[release.HeaderSize+i*sign.SlotSize : release.HeaderSize+(i+1)*sign.SlotSize])
		if errors.Is(err, sign.ErrEmptySlot) {
			continue
		}
		if err != nil {
			return err
		}
		name := fmt.Sprintf("%s.%s.minisig", base, s.ID)
		if err := os.WriteFile(name, []byte(s.Minisig("signature of a Flintwall release manifest, key "+s.ID.String())), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "minisign -Vm %s -x %s -p <key.pub>\n", base, name)
	}
	fmt.Fprintf(out, "then: tail -c +%d %s | sha256sum, against the manifest's payload-sha256\n", release.PayloadOffset+1, a[0])
	return nil
}

func statement(a []string, out io.Writer) error {
	if len(a) == 0 {
		return errors.New("usage: fw-release statement add|revoke|sign ...")
	}
	if a[0] == "sign" {
		if len(a) != 3 {
			return errors.New("usage: fw-release statement sign <file> <secret>")
		}
		b, err := os.ReadFile(a[1])
		if err != nil {
			return err
		}
		st, err := trust.ParseUnsigned(string(b))
		if err != nil {
			return err
		}
		k, err := readSecret(a[2])
		if err != nil {
			return err
		}
		if err := st.SignStatement(k); err != nil {
			return err
		}
		text, err := st.Encode()
		if err != nil {
			return err
		}
		return os.WriteFile(a[1], []byte(text), 0o644)
	}
	fs := flag.NewFlagSet("statement", flag.ContinueOnError)
	seq := fs.Int("seq", 0, "its number, one after the chain's last")
	key := fs.String("key", "", "the public key file it adds or revokes")
	roles := fs.String("roles", "", "image,index,keychain")
	channels := fs.String("channels", "", "testing,stable, for an image key")
	name := fs.String("name", "", "a name for the key")
	output := fs.String("o", "", "the statement file to write, unsigned")
	if err := fs.Parse(a[1:]); err != nil {
		return err
	}
	if *seq < 1 || *key == "" || *output == "" {
		return errors.New("usage: fw-release statement add|revoke -seq <n> -key <public> -o <file>")
	}
	b, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	line := "key=" + strings.TrimSpace(string(b))
	p, err := sign.ParsePublicKey(string(b))
	if err != nil {
		return err
	}
	st := trust.Statement{Seq: *seq, Action: a[0], Time: time.Now().UTC().Truncate(time.Second), Key: trust.Key{Public: p}}
	switch a[0] {
	case "add":
		line = "key=" + p.String() + " roles=" + *roles
		if *channels != "" {
			line += " channels=" + *channels
		}
		if *name != "" {
			line += " name=" + *name
		}
		ks, err := trust.ParseList(line, "statement", trust.AllRoles)
		if err != nil {
			return err
		}
		st.Key = ks[0]
	case "revoke":
	default:
		return fmt.Errorf("statement %q isn't add or revoke", a[0])
	}
	st.Body = st.MakeBody()
	// Unsigned, it's only the body, which statement sign then signs.
	if err := os.WriteFile(*output, st.Body, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: statement %d, %s %s. Sign it with the chain's key and, for an add, the new key: fw-release statement sign %s <secret>\n",
		*output, st.Seq, st.Action, p.ID, *output)
	return nil
}

func makeIndex(a []string, out io.Writer) error {
	fs := flag.NewFlagSet("index", flag.ContinueOnError)
	version := fs.Int64("version", 0, "the index's version, above the last published")
	key := fs.String("key", "", "the index key's secret")
	output := fs.String("o", "", "the directory to write index.json and index.json.minisig")
	issued := fs.String("issued", "", "when, RFC 3339, now if empty")
	keysFile := fs.String("keys", "", "the key list to check each release against, as a box would: signature and payload (required)")
	if err := fs.Parse(a); err != nil {
		return err
	}
	if *version < 1 || *key == "" || *output == "" || *keysFile == "" {
		return errors.New("usage: fw-release index -version <n> -key <secret> -o <dir> -keys <list> <file.fwi>...")
	}
	k, err := readSecret(*key)
	if err != nil {
		return err
	}
	when := time.Now().UTC().Truncate(time.Second)
	if *issued != "" {
		if when, err = time.Parse(time.RFC3339, *issued); err != nil {
			return err
		}
	}
	x := &index.Index{Format: index.Format, Version: *version, Issued: when, Expires: when.Add(index.Lifetime)}
	// An -issued in the past is allowed, to make a reproducible index, but not one that is already
	// expired: no box would take it.
	if !x.Expires.After(time.Now()) {
		return fmt.Errorf("an index issued %s expires %s, which has passed: use a later -issued", when.Format(time.RFC3339), x.Expires.Format(time.RFC3339))
	}
	for _, path := range fs.Args() {
		r, err := releaseOf(path, *keysFile)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		x.Releases = append(x.Releases, r)
	}
	sort.Slice(x.Releases, func(i, j int) bool { return release.CompareVersions(x.Releases[i].Version, x.Releases[j].Version) < 0 })
	data, err := x.Encode()
	if err != nil {
		return err
	}
	sig, err := index.Sign(data, x, k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*output, "index.json"), data, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*output, "index.json.minisig"), []byte(sig), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "index %d: %d releases, expires %s\n", x.Version, len(x.Releases), x.Expires.Format(time.RFC3339))
	return nil
}

// releaseOf reads a release's manifest for the index. With a key list it's checked as a box would,
// so an index never lists a file boxes would refuse.
func releaseOf(path, keysFile string) (index.Release, error) {
	f, err := os.Open(path)
	if err != nil {
		return index.Release{}, err
	}
	defer f.Close()
	if keysFile == "" {
		// The index key would vouch for a file nobody checked
		return index.Release{}, errors.New("-keys is required: the release is checked as a box would check it, signature and payload, before the index lists it")
	}
	set, err := loadSet(keysFile, "", "")
	if err != nil {
		return index.Release{}, err
	}
	h, err := release.Open(f, set)
	if err != nil {
		return index.Release{}, err
	}
	m := h.Manifest
	// The payload is checked, and the hash and size the index carries come from this same open file,
	// not from a second open of the path that could be another file by then.
	st, err := f.Stat()
	if err != nil {
		return index.Release{}, err
	}
	size := st.Size()
	if err := h.Payload(f, size); err != nil {
		return index.Release{}, err
	}
	sh := sha256.New()
	if _, err := io.Copy(sh, io.NewSectionReader(f, 0, size)); err != nil {
		return index.Release{}, err
	}
	sum := hex.EncodeToString(sh.Sum(nil))
	r := index.Release{Version: m.Version, Channel: m.Channel, Arch: m.Arch, Counter: m.Counter, Severity: m.Severity,
		Advisories: m.Advisories, Alpine: m.Alpine, Released: m.Released, File: filepath.Base(path), Size: size, SHA256: sum,
		MinPrevious: m.MinPrevious, SteppingStone: m.SteppingStone, NotesSHA256: m.NotesSHA256}
	if m.NotesSHA256 != "" {
		// The notes file sits beside the release (pack writes it there). Its size goes into the index
		// so a box can bound the download, and it must be the file the release was signed with.
		b, err := os.ReadFile(notesPath(path))
		if err != nil {
			return index.Release{}, fmt.Errorf("the release has notes, and the notes file beside it can't be read: %w", err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != m.NotesSHA256 {
			return index.Release{}, fmt.Errorf("%s isn't the notes the release was signed with", notesPath(path))
		}
		r.Notes = filepath.Base(notesPath(path))
		r.NotesSize = int64(len(b))
	}
	return r, nil
}

// notesPath is a release file's notes file: the same name with .notes for .fwi.
func notesPath(fwi string) string { return strings.TrimSuffix(fwi, ".fwi") + ".notes" }
