// Package upload takes a file through the API in chunks into a directory only the core writes: an
// addon's package, or a container's component bundle or image layout (A-1881). It is the update
// flow's upload (internal/recon/update/offline.go) made general: offset 0 starts a file, each later
// chunk must start where the partial file ends, the file is refused on its first bytes if its kind's
// header is wrong, and done=yes closes it, checks a SHA-256 the caller gave, and puts it under its
// name. A partial file is hidden (a leading dot), so nothing installs half a file.
package upload

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// MaxChunk is the most one call carries, decoded: eight MiB is under the API's body cap once it is
// base64, as for the update flow's upload.
const MaxChunk = 8 << 20

const partPrefix = ".upload-"

// Kind is one sort of file a directory takes, by its name's ending.
type Kind struct {
	Ext string
	// Max is the most a file of this kind may be.
	Max int64
	// Head checks the start of the file, given everything held so far (at most HeadMax bytes). It
	// answers done once it has seen enough to say the header is good, and an error the moment it is
	// not; until done it is asked again with each chunk, and at the end with the whole file, when it
	// must decide.
	Head    HeadFunc
	HeadMax int
}

// Dir is an upload directory.
type Dir struct {
	Path string
	// Quota is the most the directory may hold, uploads in progress included.
	Quota int64
	Kinds []Kind
	// Code is the error code a refusal carries, such as E-ADDON-3.
	Code string
	// NoReplace refuses a file whose name is taken, when it starts and again when it is closed, and
	// never writes over one: a backup that is on the box already is not replaced by an upload.
	NoReplace bool
	// NameCheck, when set, is a rule on a name beyond the directory's own: a name the directory's owner
	// would later refuse to delete or use is refused at the upload.
	NameCheck func(name string) error
	// Room, when set, is asked before each chunk is written, with the bytes it adds: an error refuses it
	// and the partial file is deleted, so an upload does not fill the disk.
	Room func(more int64) error
	mu   sync.Mutex
}

var (
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,250}$`)
	hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Chunk is one call's arguments.
type Chunk struct {
	Name   string
	Offset int64
	Data   []byte
	Done   bool
	// SHA256, when set on the last chunk, is what the whole file's hash must be.
	SHA256 string
}

func (d *Dir) errf(f string, a ...any) error {
	return fmt.Errorf("%s: %s", d.Code, fmt.Sprintf(f, a...))
}

// ChunkFrom reads a chunk from an action's arguments: the file's name under nameKey, offset, data
// (base64), done and sha256.
func (d *Dir) ChunkFrom(args map[string]any, nameKey string) (Chunk, error) {
	var c Chunk
	c.Name, _ = args[nameKey].(string)
	switch v := args["offset"].(type) {
	case nil:
	case float64:
		c.Offset = int64(v)
	case int64:
		c.Offset = v
	case int:
		c.Offset = int64(v)
	case json.Number:
		c.Offset, _ = v.Int64()
	default:
		return c, d.errf("offset: must be a number of bytes")
	}
	if c.Offset < 0 {
		return c, d.errf("offset: can't be negative")
	}
	c.Done, _ = args["done"].(bool)
	c.SHA256, _ = args["sha256"].(string)
	text, _ := args["data"].(string)
	if base64.StdEncoding.DecodedLen(len(text)) > MaxChunk+2 {
		return c, d.errf("data: a chunk is at most %d bytes", MaxChunk)
	}
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return c, d.errf("data: must be base64")
	}
	if len(data) > MaxChunk {
		return c, d.errf("data: a chunk is at most %d bytes", MaxChunk)
	}
	c.Data = data
	return c, nil
}

func (d *Dir) kind(name string) (Kind, bool) {
	for _, k := range d.Kinds {
		if strings.HasSuffix(name, k.Ext) && len(name) > len(k.Ext) {
			return k, true
		}
	}
	return Kind{}, false
}

func (d *Dir) exts() string {
	var out []string
	for _, k := range d.Kinds {
		out = append(out, k.Ext)
	}
	return strings.Join(out, " or ")
}

// ValidName says whether a name is one a file here may have.
func (d *Dir) ValidName(name string) bool {
	_, ok := d.kind(name)
	return ok && nameRE.MatchString(name)
}

func (d *Dir) part(name string) string { return filepath.Join(d.Path, partPrefix+name+".part") }

// used is the bytes the directory's files take, uploads in progress included.
func (d *Dir) used() int64 {
	ents, err := os.ReadDir(d.Path)
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range ents {
		if e.Type().IsRegular() {
			if fi, err := e.Info(); err == nil {
				n += fi.Size()
			}
		}
	}
	return n
}

// HeadFunc is a Kind's Head.
type HeadFunc func(b []byte, final bool) (done bool, err error)

// Receive takes one chunk. It answers the name, the size held and the next offset, and once done the
// file's SHA-256 too. head, when not nil, checks the header in place of the kind's own, for a check
// that depends on the caller's state, such as the trust store.
func (d *Dir) Receive(c Chunk, head HeadFunc) (map[string]any, error) {
	k, ok := d.kind(c.Name)
	if ok && head != nil {
		k.Head = head
	}
	if !ok || !nameRE.MatchString(c.Name) {
		return nil, d.errf("name %q: must be a file's name ending in %s, of letters, digits, dots, dashes and underscores", c.Name, d.exts())
	}
	if d.NameCheck != nil {
		if err := d.NameCheck(c.Name); err != nil {
			return nil, err
		}
	}
	if c.SHA256 != "" && !hashRE.MatchString(c.SHA256) {
		return nil, d.errf("sha256: must be 64 lower-case hex digits")
	}
	if len(c.Data) == 0 && !c.Done {
		return nil, d.errf("data: a chunk with no bytes sends nothing: send the file, or done=yes to close it")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := os.MkdirAll(d.Path, 0o700); err != nil {
		return nil, d.errf("%v", err)
	}
	part := d.part(c.Name)
	if d.NoReplace && c.Offset == 0 {
		if _, err := os.Lstat(filepath.Join(d.Path, c.Name)); err == nil {
			return nil, d.errf("%s is on the box already: delete it first", c.Name)
		}
	}
	var have int64
	if fi, err := os.Lstat(part); err == nil && fi.Mode().IsRegular() {
		have = fi.Size()
	}
	if c.Offset == 0 {
		if have > 0 {
			os.Remove(part)
		}
		have = 0
	} else if c.Offset != have {
		return nil, d.errf("the partial %s is %d bytes here, not %d: send from offset %d", c.Name, have, c.Offset, have)
	}
	size := have + int64(len(c.Data))
	if size > k.Max {
		os.Remove(part)
		return nil, d.errf("%s would be %d bytes, over the %d a %s file may be: the partial file is deleted", c.Name, size, k.Max, k.Ext)
	}
	if used := d.used(); d.Quota > 0 && used+int64(len(c.Data)) > d.Quota {
		os.Remove(part)
		return nil, d.errf("the upload directory holds %d bytes and this would take it over %d: remove an uploaded file first (remove-upload). The partial file is deleted", used, d.Quota)
	}
	if d.Room != nil {
		if err := d.Room(int64(len(c.Data))); err != nil {
			os.Remove(part)
			return nil, d.errf("%v. The partial file is deleted", err)
		}
	}
	// The header is checked before the chunk is written, so a file refused on its first bytes leaves
	// nothing behind.
	if k.Head != nil && have < int64(k.HeadMax) {
		b, err := d.head(part, have, k.HeadMax)
		if err != nil {
			os.Remove(part)
			return nil, d.errf("%v", err)
		}
		b = append(b, c.Data[:min(len(c.Data), k.HeadMax-len(b))]...)
		final := c.Done || len(b) >= k.HeadMax
		decided, herr := k.Head(b, final)
		if herr == nil && final && !decided {
			herr = errors.New("its header is not whole")
		}
		if herr != nil {
			os.Remove(part)
			return nil, d.errf("%s: %v. The upload is refused and the partial file deleted", c.Name, herr)
		}
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, d.errf("%v", err)
	}
	_, werr := f.Write(c.Data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(part)
		return nil, d.errf("the chunk can't be written, so the partial file is deleted: %v", errors.Join(werr, cerr))
	}
	if !c.Done {
		return map[string]any{"name": c.Name, "size": size, "next-offset": size}, nil
	}
	sum, err := fileSum(part)
	if err != nil {
		os.Remove(part)
		return nil, d.errf("%v", err)
	}
	if c.SHA256 != "" && sum != c.SHA256 {
		os.Remove(part)
		return nil, d.errf("%s has SHA-256 %s here, not the %s given: the file is deleted, send it again", c.Name, sum, c.SHA256)
	}
	if d.NoReplace {
		// A link fails where the name is taken, which a rename would silently write over.
		err = os.Link(part, filepath.Join(d.Path, c.Name))
		if errors.Is(err, fs.ErrExist) {
			os.Remove(part)
			return nil, d.errf("%s is on the box already: delete it first", c.Name)
		}
		os.Remove(part)
	} else {
		err = os.Rename(part, filepath.Join(d.Path, c.Name))
	}
	if err != nil {
		os.Remove(part)
		return nil, d.errf("%v", err)
	}
	return map[string]any{"name": c.Name, "size": size, "sha256": sum, "uploaded": true}, nil
}

// head reads what the partial file holds of the first n bytes.
func (d *Dir) head(part string, have int64, n int) ([]byte, error) {
	if have == 0 {
		return nil, nil
	}
	f, err := os.Open(part)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, min(int64(n), have))
	_, err = io.ReadFull(f, b)
	return b, err
}

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SweepParts removes the partial uploads that were last written before cutoff, and says how many: an
// upload that was never finished leaves its part file for good otherwise.
func (d *Dir) SweepParts(cutoff time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	ents, err := os.ReadDir(d.Path)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, partPrefix) || !strings.HasSuffix(name, ".part") || !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().Before(cutoff) && os.Remove(filepath.Join(d.Path, name)) == nil {
			n++
		}
	}
	return n
}

// Remove deletes an uploaded file and any partial upload of the same name.
func (d *Dir) Remove(name string) (map[string]any, error) {
	if !d.ValidName(name) {
		return nil, d.errf("name %q: must be an uploaded file's name", name)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	removed := false
	for _, p := range []string{filepath.Join(d.Path, name), d.part(name)} {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			if err := os.Remove(p); err != nil {
				return nil, err
			}
			removed = true
		}
	}
	if !removed {
		return nil, d.errf("%s isn't uploaded", name)
	}
	return map[string]any{"removed": name}, nil
}

// List is the directory's files, one line each, with uploads in progress said to be.
func (d *Dir) List() []string {
	ents, err := os.ReadDir(d.Path)
	if err != nil {
		return []string{}
	}
	out := []string{}
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil || !e.Type().IsRegular() {
			continue
		}
		n := e.Name()
		if p, ok := strings.CutPrefix(n, partPrefix); ok {
			if name, ok := strings.CutSuffix(p, ".part"); ok {
				out = append(out, fmt.Sprintf("%s: an upload in progress, %d bytes so far", name, fi.Size()))
			}
			continue
		}
		if strings.HasPrefix(n, ".") {
			continue
		}
		out = append(out, fmt.Sprintf("%s: %d bytes, %s", n, fi.Size(), fi.ModTime().UTC().Format("2006-01-02T15:04:05Z")))
	}
	slices.Sort(out)
	return out
}

// Refuse turns an error of ChunkFrom or Receive into the refusal an action gives: the caller's own
// argument is wrong, so it is a 400 tied to arg, with the directory's code and the text without it.
func (d *Dir) Refuse(arg string, err error) error {
	return recon.BadArg(arg, d.Code, "%s", strings.TrimPrefix(err.Error(), d.Code+": "))
}
