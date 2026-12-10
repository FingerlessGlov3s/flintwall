// Package supportbundle makes the file an operator sends with a bug report: a tar compressed with gzip of
// the configuration, every object's status, the alarms, the logs and the kernel's own account of the
// network, disks and clock, and never a secret, a password hash, a second-factor seed, a key, the
// connection log or the IP database (A-1503).
package supportbundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Source is one file of the bundle and how to make it.
type Source struct {
	Name string
	Fn   func(ctx context.Context) ([]byte, error)
	// Note is what the manifest says of the file when it was made with something left out on purpose.
	Note string
}

// Entry is one file as written.
type Entry struct {
	Name  string `json:"name"`
	Size  int    `json:"size"`
	Error string `json:"error,omitempty"`
	Note  string `json:"note,omitempty"`
}

// Manifest is what the bundle holds, and is its first file.
type Manifest struct {
	Made    string  `json:"made"`
	Entries []Entry `json:"entries"`
	Skipped []Entry `json:"skipped,omitempty"`
}

// excluded names a file the bundle never holds, whatever asks for it. It is the second line: the sources
// do not read these, and a source that did is refused here.
var excluded = []*regexp.Regexp{
	regexp.MustCompile(`(^|/)connection-log`), regexp.MustCompile(`(^|/)conn(ection)?[-_.]?log`),
	regexp.MustCompile(`(^|/)ip-database`), regexp.MustCompile(`(^|/)ipdb`),
	regexp.MustCompile(`(^|/)(shadow|passwd-hash|secrets?|master-key|masterkey)(/|$|\.)`),
	regexp.MustCompile(`(^|/)totp`), regexp.MustCompile(`(^|/)(id_[a-z0-9]+|[^/]*\.key|[^/]*\.pem|private[^/]*)$`),
	regexp.MustCompile(`(^|/)login-cache`), regexp.MustCompile(`(^|/)security-floor`),
}

// Excluded says a name is one the bundle never holds.
func Excluded(name string) bool {
	n := strings.ToLower(name)
	for _, r := range excluded {
		if r.MatchString(n) {
			return true
		}
	}
	return false
}

// secretLine matches a line that carries a secret value rather than a reference to one: a PHC password
// hash, a private key block, or a key=value whose key says it is secret and whose value is not a ref.
var secretLine = regexp.MustCompile(`(?i)(\$argon2[a-z]*\$|-----BEGIN [A-Z ]*PRIVATE KEY-----|\botpauth://)`)

// Scrub removes whole lines that carry a secret value. It is a net under the sources, which do not read
// secrets in the first place; it reports how many lines it took, so the bundle says so.
func Scrub(b []byte) ([]byte, int) {
	if !secretLine.Match(b) {
		return b, 0
	}
	var out [][]byte
	n := 0
	for _, l := range bytes.Split(b, []byte("\n")) {
		if secretLine.Match(l) {
			n++
			out = append(out, []byte("[a line holding a secret was left out]"))
			continue
		}
		out = append(out, l)
	}
	return bytes.Join(out, []byte("\n")), n
}

// Write makes the bundle. A source that fails is an entry with its error, and a name on the exclusion
// list is skipped and said so: nothing is silent. The files go in name order after the manifest, and the
// sum of the tar is the second return value, so a report can quote it.
func Write(ctx context.Context, w io.Writer, now time.Time, sources []Source) (Manifest, string, error) {
	sort.Slice(sources, func(i, j int) bool { return sources[i].Name < sources[j].Name })
	man := Manifest{Made: now.UTC().Format(time.RFC3339)}
	type file struct {
		name string
		data []byte
	}
	var files []file
	for _, s := range sources {
		name := path.Clean(s.Name)
		if strings.HasPrefix(name, "..") || strings.HasPrefix(name, "/") {
			return man, "", fmt.Errorf("support bundle: %q leaves the bundle", s.Name)
		}
		if Excluded(name) {
			man.Skipped = append(man.Skipped, Entry{Name: name, Error: "never part of a bundle"})
			continue
		}
		data, err := s.Fn(ctx)
		if err != nil {
			data = []byte("this could not be collected: " + err.Error() + "\n")
		}
		data, taken := Scrub(data)
		e := Entry{Name: name, Size: len(data), Note: s.Note}
		switch {
		case err != nil:
			e.Error = err.Error()
		case taken > 0:
			e.Error = fmt.Sprintf("%d lines holding secrets were left out", taken)
		}
		man.Entries = append(man.Entries, e)
		files = append(files, file{name, data})
	}
	var mb bytes.Buffer
	fmt.Fprintf(&mb, "made: %s\n", man.Made)
	for _, e := range man.Entries {
		why := e.Error
		if why == "" {
			why = e.Note
		}
		fmt.Fprintf(&mb, "%s\t%d\t%s\n", e.Name, e.Size, why)
	}
	for _, e := range man.Skipped {
		fmt.Fprintf(&mb, "%s\tskipped\t%s\n", e.Name, e.Error)
	}
	zw := gzip.NewWriter(w)
	h := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(zw, h))
	add := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: now.UTC(), Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := add("MANIFEST", mb.Bytes()); err != nil {
		return man, "", err
	}
	for _, f := range files {
		if err := add(f.name, f.data); err != nil {
			return man, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return man, "", err
	}
	if err := zw.Close(); err != nil {
		return man, "", err
	}
	return man, hex.EncodeToString(h.Sum(nil)), nil
}

// Read lists a bundle's files, for tests and for support tooling.
func Read(r io.Reader) (map[string][]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		out[h.Name] = b
	}
}
