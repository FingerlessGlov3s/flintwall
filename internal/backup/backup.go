// Package backup is the backup file: what it holds, how it is sealed under a passphrase, and which
// files at a target are this box's own. The master key is never in one (A-503): secrets travel
// sealed under the passphrase, and a restore puts them under the new box's own key.
package backup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// Magic starts every backup file.
const Magic = "FWBAK1\n"

// Suffix ends every backup file's name.
const Suffix = ".fwbak"

// FormatName and Version say what the file is. A file with a newer version than this build reads
// is refused, not guessed at.
const (
	FormatName = "flintwall-backup"
	// Version is the newest this build reads. A file with no dataset streams is written as version 1,
	// so an older image still reads it. Version 2 held the streams inside one sealed body, built in
	// memory; it is read and no longer written. A file with streams is version 3, the streamed file
	// (stream.go, A-2710), which an older image refuses rather than restore the config and drop the
	// data without saying.
	Version = 3
)

// MinPassphrase is the shortest passphrase, in bytes.
const MinPassphrase = 12

// maxHeader and MaxSize stop a hostile file from filling memory.
const (
	maxHeader = 64 << 10
	// MaxSize is the biggest file of version 1 or 2 read, which is read whole, and the most the
	// download and upload actions carry. A streamed file (version 3) has no limit but the disk.
	MaxSize = 384 << 20
)

// Header is the part of a file that can be read without the passphrase. It says nothing secret:
// which box, which revision, when, and whether secrets are inside.
type Header struct {
	Format        string    `json:"format"`
	Version       int       `json:"version"`
	Box           string    `json:"box"`
	SchemaVersion int       `json:"schema-version"`
	Revision      int       `json:"revision"`
	Time          time.Time `json:"time"`
	HasSecrets    bool      `json:"has-secrets"`
	// Datasets and DatasetBytes say how many container volumes the file holds and how much stream:
	// counts only. Which ones are inside is in the sealed body. A streamed file is written before its
	// streams' sizes are known, so its DatasetBytes is 0 and the sizes are in its end frame.
	Datasets     int   `json:"datasets,omitempty"`
	DatasetBytes int64 `json:"dataset-bytes,omitempty"`
	// Framing, NoncePrefix and FrameSize are a streamed file's (version 3): the frames' layout, the
	// random first 16 bytes of every frame's nonce, and the most plaintext a frame holds.
	Framing     string `json:"framing,omitempty"`
	NoncePrefix string `json:"nonce-prefix,omitempty"`
	FrameSize   int    `json:"frame-size,omitempty"`
	// Salt is the key derivation's (argon2id, as every passphrase here). The cipher is
	// XChaCha20-Poly1305, and the header is bound into the body's tag.
	Salt   string `json:"salt"`
	Cipher string `json:"cipher"`
}

// Payload is what the body holds: the config in the form /export gives, with the secrets sealed
// under the same passphrase when the file has them, and the user-owned state that is not config.
type Payload struct {
	Config   json.RawMessage `json:"config"`
	Personal *Personal       `json:"personal,omitempty"`
	// Datasets are container volumes, each a `zfs send` stream of one snapshot (BACKUP-CT-1). They are
	// in the sealed body whatever the file's secrets: a volume holds whatever the container wrote.
	Datasets []DatasetImage `json:"datasets,omitempty"`
}

// DatasetImage is one container volume in a backup. Mount and Container are the rows' ids, which a
// restore finds the volume by: the ids come back with the restored config. The names are for
// people. Dataset is where it was on the box that made the backup, kept for the record only.
type DatasetImage struct {
	Mount         string    `json:"mount"`
	MountName     string    `json:"mount-name"`
	Container     string    `json:"container"`
	ContainerName string    `json:"container-name"`
	Dataset       string    `json:"dataset"`
	Snapshot      string    `json:"snapshot"`
	Created       time.Time `json:"created"`
	// IDBase is the first host id of the range the volume's files are owned in, as the volume recorded it
	// when the snapshot was taken (A-2744); nil when it recorded none. A restore puts it back on the
	// volume, and the container host moves the files into the range of the box's own container.
	IDBase *int64 `json:"id-base,omitempty"`
	// Stream is the volume's stream in a version 2 file, and empty in a streamed one, whose streams
	// follow the payload in frames of their own. Bytes is its size, once read; never in the file.
	Stream []byte `json:"stream,omitempty"`
	Bytes  int64  `json:"-"`
}

// StreamBytes is how much stream the images add up to.
func StreamBytes(imgs []DatasetImage) int64 {
	var n int64
	for _, d := range imgs {
		n += int64(len(d.Stream))
	}
	return n
}

// Personal is state that belongs to users and is in no commit: their preferences, and, in a file
// with secrets, their TOTP enrolments (A-502).
type Personal struct {
	Preferences json.RawMessage `json:"preferences,omitempty"`
	TOTP        json.RawMessage `json:"totp,omitempty"`
}

// Errors a caller can tell apart.
var (
	ErrFormat     = errors.New("not a Flintwall backup")
	ErrPassphrase = errors.New("wrong passphrase, or the file was changed")
)

func aad(hdr []byte) string {
	sum := sha256.Sum256(hdr)
	return "fwbak:" + hex.EncodeToString(sum[:])
}

// Seal makes a backup file with no container volumes: version 1, which every image reads. A file
// with volumes is streamed (NewWriter).
func Seal(h Header, p Payload, passphrase string) ([]byte, error) {
	if len(passphrase) < MinPassphrase {
		return nil, fmt.Errorf("the passphrase must be at least %d bytes", MinPassphrase)
	}
	key, err := store.NewPassKey(passphrase)
	if err != nil {
		return nil, err
	}
	if len(p.Datasets) > 0 {
		return nil, errors.New("a backup with container volumes is a streamed file")
	}
	h.Format, h.Version, h.Salt, h.Cipher = FormatName, 1, key.Salt, "xchacha20poly1305"
	h.Datasets, h.DatasetBytes = 0, 0
	h.Framing, h.NoncePrefix, h.FrameSize = "", "", 0
	h.Time = h.Time.UTC().Truncate(time.Second)
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	body, err := key.Seal(aad(hb), plain)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString(Magic)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(hb)))
	out.Write(n[:])
	out.Write(hb)
	out.WriteString(body)
	return out.Bytes(), nil
}

// parseHeader reads and checks a header's bytes.
func parseHeader(hb []byte) (Header, error) {
	var h Header
	if err := json.Unmarshal(hb, &h); err != nil || h.Format != FormatName {
		return h, ErrFormat
	}
	if h.Version > Version {
		return h, fmt.Errorf("this backup is version %d and this image reads up to %d: update the box first", h.Version, Version)
	}
	if h.Version < 1 || h.Cipher != "xchacha20poly1305" {
		return h, ErrFormat
	}
	if h.Version >= StreamVersion {
		prefix, err := base64.StdEncoding.DecodeString(h.NoncePrefix)
		if h.Framing != framing || err != nil || len(prefix) != noncePrefixLen || h.FrameSize < minFrameSize || h.FrameSize > maxFrameSize || h.Datasets < 0 {
			return h, ErrFormat
		}
	}
	return h, nil
}

func split(data []byte) (Header, []byte, []byte, error) {
	var h Header
	if !bytes.HasPrefix(data, []byte(Magic)) || len(data) < len(Magic)+4 {
		return h, nil, nil, ErrFormat
	}
	rest := data[len(Magic):]
	n := binary.BigEndian.Uint32(rest)
	rest = rest[4:]
	if n == 0 || n > maxHeader || int(n) > len(rest) {
		return h, nil, nil, ErrFormat
	}
	hb, body := rest[:n], rest[n:]
	h, err := parseHeader(hb)
	if err != nil {
		return h, nil, nil, err
	}
	if h.Version < StreamVersion && len(data) > MaxSize {
		return h, nil, nil, ErrFormat
	}
	return h, hb, body, nil
}

// HeadMax is how much of the start of a file CheckHead may need: the magic, the length and the
// longest header.
const HeadMax = len(Magic) + 4 + maxHeader

// CheckHead checks the start of a file as it arrives, for an upload: done once the header is whole and
// good, an error the moment it can't be a backup's, and not done while more bytes are needed. At the
// end (final) a header that is not whole is an error.
func CheckHead(b []byte, final bool) (bool, error) {
	n := min(len(b), len(Magic))
	if !bytes.HasPrefix([]byte(Magic), b[:n]) {
		return false, ErrFormat
	}
	if len(b) < len(Magic)+4 {
		if final {
			return false, ErrFormat
		}
		return false, nil
	}
	hl := binary.BigEndian.Uint32(b[len(Magic):])
	if hl == 0 || hl > maxHeader {
		return false, ErrFormat
	}
	if len(b) < len(Magic)+4+int(hl) {
		if final {
			return false, ErrFormat
		}
		return false, nil
	}
	if _, err := ReadHeader(b); err != nil {
		return false, err
	}
	return true, nil
}

// ReadHeader reads what needs no passphrase.
func ReadHeader(data []byte) (Header, error) {
	h, _, _, err := split(data)
	return h, err
}

// Open reads a whole backup file held in memory, of any version, and checks all of it. A streamed
// file's volumes come back with their streams, so this is for files that fit in memory; a box reads
// a large one with ReadFrom. A wrong passphrase, or a changed file, opens nothing.
func Open(data []byte, passphrase string) (Header, Payload, error) {
	var p Payload
	f, err := ReadFrom(bytes.NewReader(data))
	if err != nil {
		return Header{}, p, err
	}
	if p, err = f.Unlock(passphrase); err != nil {
		return f.Header, Payload{}, err
	}
	if f.Header.Version >= StreamVersion {
		for {
			i, r, err := f.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return f.Header, Payload{}, err
			}
			if p.Datasets[i].Stream, err = io.ReadAll(r); err != nil {
				return f.Header, Payload{}, err
			}
			p.Datasets[i].Bytes = int64(len(p.Datasets[i].Stream))
		}
	}
	if err := f.Finish(); err != nil {
		return f.Header, Payload{}, err
	}
	return f.Header, p, nil
}

// nameTime is the time in a file's name: UTC, to the millisecond.
const nameTime = "20060102T150405.000Z"

var nameRe = regexp.MustCompile(`^(.+)-([0-9]+)-([0-9]{8}T[0-9]{6}\.[0-9]{3}Z)-([0-9a-f]{8})` + regexp.QuoteMeta(Suffix) + `$`)

// BoxName is a box's name as it appears in file names: lower-case letters, digits and dashes.
func BoxName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "box"
	}
	return s
}

// Tag is the random part of a name. Two backups in the same millisecond, from one box or from two
// restored from the same file, still get names of their own, so one never takes the other's place.
func Tag() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("backup: no randomness: " + err.Error()) // crypto/rand doesn't fail on Linux
	}
	return hex.EncodeToString(b[:])
}

// Name is a new file's name: the box, the revision, the time in UTC to the millisecond, and a random
// part, so no two backups are given the same name (A-503).
func Name(box string, rev int, t time.Time) string {
	return BoxName(box) + "-" + strconv.Itoa(rev) + "-" + t.UTC().Format(nameTime) + "-" + Tag() + Suffix
}

// ParsedName is what a file's name says.
type ParsedName struct {
	Box  string
	Rev  int
	Time time.Time
	Tag  string
}

// ParseName reads a name made by Name. Anything else isn't a backup this box made, and is never
// listed for pruning.
func ParseName(name string) (ParsedName, bool) {
	m := nameRe.FindStringSubmatch(name)
	if m == nil {
		return ParsedName{}, false
	}
	rev, err := strconv.Atoi(m[2])
	if err != nil {
		return ParsedName{}, false
	}
	t, err := time.Parse(nameTime, m[3])
	if err != nil {
		return ParsedName{}, false
	}
	return ParsedName{Box: m[1], Rev: rev, Time: t, Tag: m[4]}, true
}

// Prune says which of the names to delete to keep the newest `keep` of this box's own files.
// Files of another name, or no recognisable one, are never in the answer: a target can be shared,
// and what was put there by someone else is not ours to remove.
//
// The time in a name is the box's clock when the backup was made, which can be wrong: a dead clock
// before time is set, or one set far ahead. A later backup never has a lower revision than
// an earlier one, so when one of this box's files has a higher revision but an earlier time than
// another, the clock (or the revision count, after going back to an older boot environment) can't
// be trusted to say which is newest. Then nothing is deleted, and held says why, for an alarm:
// keeping too many is safe, deleting the good ones isn't. Within one revision the order is the
// time's: those files hold the same config. The file just written, `just`, is never deleted.
func Prune(names []string, box string, keep int, just string) (del []string, held string) {
	own := BoxName(box)
	type item struct {
		name string
		p    ParsedName
	}
	var mine []item
	for _, n := range names {
		if p, ok := ParseName(n); ok && p.Box == own {
			mine = append(mine, item{n, p})
		}
	}
	// By revision, oldest first: each revision's files must be no older than every lower revision's.
	slices.SortFunc(mine, func(a, b item) int {
		if a.p.Rev != b.p.Rev {
			return a.p.Rev - b.p.Rev
		}
		return a.p.Time.Compare(b.p.Time)
	})
	var latest item // the latest-dated file of the revisions below the current one
	for i := 0; i < len(mine); {
		j := i
		for j < len(mine) && mine[j].p.Rev == mine[i].p.Rev {
			if latest.name != "" && mine[j].p.Time.Before(latest.p.Time) {
				return nil, fmt.Sprintf("old backups of box %s weren't pruned: %s (revision %d) is dated %s, before %s (revision %d), so the clock was wrong when one was made, or the revisions went back; remove the files that are wrong to let retention run",
					own, mine[j].name, mine[j].p.Rev, mine[j].p.Time.UTC().Format(time.RFC3339), latest.name, latest.p.Rev)
			}
			j++
		}
		for k := i; k < j; k++ {
			if latest.name == "" || mine[k].p.Time.After(latest.p.Time) {
				latest = mine[k]
			}
		}
		i = j
	}
	slices.SortFunc(mine, func(a, b item) int {
		switch {
		case a.p.Time.After(b.p.Time):
			return -1
		case a.p.Time.Before(b.p.Time):
			return 1
		case a.p.Rev != b.p.Rev:
			return b.p.Rev - a.p.Rev
		}
		return strings.Compare(b.name, a.name)
	})
	if keep < 1 {
		keep = 1
	}
	// The file just written takes one of the places wherever its time puts it, and is never deleted.
	others := keep
	if slices.ContainsFunc(mine, func(it item) bool { return it.name == just }) {
		others--
	}
	for _, it := range mine {
		switch {
		case it.name == just:
		case others > 0:
			others--
		default:
			del = append(del, it.name)
		}
	}
	return del, ""
}
