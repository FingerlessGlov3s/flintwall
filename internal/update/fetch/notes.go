package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/release"
)

var notesFileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// maxNotesFetched is how many releases' notes one source's fetch takes: the newest, which are the ones
// on offer.
const maxNotesFetched = 16

// fetchNotes reads the release notes an index offers, the newest releases first, each within the size
// the index states and never more than index.MaxNotes. It reads the index without trusting it: it only
// decides what to ask for, and the caller that holds the verified index checks every file against
// that index's size and hash (A-2376). A file it can't get is named in the second result.
func fetchNotes(ctx context.Context, cl *http.Client, base *url.URL, data []byte, timeout time.Duration) (map[string][]byte, map[string]string) {
	rels := notesWanted(data)
	if rels == nil {
		return nil, nil
	}
	notes, errs := map[string][]byte{}, map[string]string{}
	// One budget for all the notes of a source, not one for each: a source that sends headers and no body
	// for each of sixteen files would hold the check for sixteen timeouts.
	nctx, ncancel := context.WithTimeout(ctx, timeout)
	defer ncancel()
	for _, r := range rels {
		if nctx.Err() != nil {
			if _, done := notes[r.Notes]; !done && notesFileRe.MatchString(r.Notes) {
				errs[r.Notes] = "not fetched: the source's time for notes ran out"
			}
			continue
		}
		if _, done := notes[r.Notes]; done {
			continue
		}
		if !notesFileRe.MatchString(r.Notes) {
			errs[r.Notes] = "not a notes file's name"
			continue
		}
		u := *base
		u.Path = strings.TrimRight(u.Path, "/") + "/" + r.Notes
		u.RawPath = ""
		b, err := get(nctx, cl, u.String(), r.NotesSize)
		if err != nil {
			errs[r.Notes] = err.Error()
			continue
		}
		notes[r.Notes] = b
	}
	return notes, errs
}

func validVersion(v string) bool { return release.ValidVersion(v) }

// notesText checks a fetched notes file against what the verified index says of it: its size, its
// SHA-256, and that it is text. It returns the text, or why it can't be offered.
func notesText(r index.Release, b []byte) (string, string) {
	switch {
	case int64(len(b)) != r.NotesSize:
		return "", fmt.Sprintf("the release notes are %d bytes, and the index says %d", len(b), r.NotesSize)
	case !strings.EqualFold(sum256(b), r.NotesSHA256):
		return "", "the release notes don't match the index's SHA-256"
	case !utf8.Valid(b) || strings.ContainsRune(string(b), 0):
		return "", "the release notes aren't text"
	}
	return string(b), ""
}

func sum256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// notesWanted is the releases of an index, read without trusting it, whose notes are worth asking
// for: the newest maxNotesFetched with notes of a size that can be taken. Nil for an index that is not
// format 2 or not JSON.
func notesWanted(data []byte) []index.Release {
	var x index.Index
	if json.Unmarshal(data, &x) != nil || x.Format < 2 {
		return nil
	}
	rels := make([]index.Release, 0, len(x.Releases))
	for _, r := range x.Releases {
		if r.HasNotes() && r.NotesSize <= index.MaxNotes && validVersion(r.Version) {
			rels = append(rels, r)
		}
	}
	sort.SliceStable(rels, func(i, j int) bool { return release.CompareVersions(rels[i].Version, rels[j].Version) > 0 })
	if len(rels) > maxNotesFetched {
		rels = rels[:maxNotesFetched]
	}
	return rels
}

// readStagedNotes reads the notes files an index offers from the directory of a staged index: each
// is <name>.notes as the index names it, put there with upload or from a USB volume. A file that is
// not there is left out, so the offer says the notes weren't fetched; one that is there is read up to
// index.MaxNotes and checked against the verified index's size and hash by the caller, as a fetched one
// is. A link or a directory is no notes file.
func readStagedNotes(dir string, data []byte) (map[string][]byte, map[string]string) {
	notes, errs := map[string][]byte{}, map[string]string{}
	for _, r := range notesWanted(data) {
		if _, done := notes[r.Notes]; done {
			continue
		}
		if !notesFileRe.MatchString(r.Notes) {
			errs[r.Notes] = "not a notes file's name"
			continue
		}
		p := filepath.Join(dir, r.Notes)
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if !fi.Mode().IsRegular() {
			errs[r.Notes] = "not a regular file"
			continue
		}
		if fi.Size() > index.MaxNotes {
			errs[r.Notes] = fmt.Sprintf("over the %d bytes allowed", index.MaxNotes)
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			errs[r.Notes] = err.Error()
			continue
		}
		notes[r.Notes] = b
	}
	return notes, errs
}
