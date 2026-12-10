package fetch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"flintwall.org/flintwall/internal/update/index"
)

// Fetched is what the unprivileged half of a check brought back: each source's index and signature
// as bytes, or why that source failed. The network half runs as the updater's own user (A-1394), so
// that download-via and an output rule for that user cover the index check too; the half that holds
// the kept state, and decides, runs as root and reads this. Root treats every byte of it as untrusted:
// the signature is checked before anything is read as an index, and a source with no entry fails.
type Fetched struct {
	Sources []FetchedSource `json:"sources"`
}

// FetchedSource is one source's outcome.
type FetchedSource struct {
	URL   string `json:"url"`
	Index []byte `json:"index,omitempty"`
	Sig   string `json:"sig,omitempty"`
	Error string `json:"error,omitempty"`
	// Notes are the release notes files the index offers, by file name, each fetched within the size
	// the index claims and at most MaxNotes; NotesErrors says why one could not be. Root checks each
	// against the size and hash of the index it verified, so none of this is trusted (A-2376).
	Notes       map[string][]byte `json:"notes,omitempty"`
	NotesErrors map[string]string `json:"notes-errors,omitempty"`
}

// maxFetchedFile bounds the file root reads: eight sources of an index and a signature at most.
const maxFetchedFile = 8*(MaxIndex+MaxSignature) + 1<<20 + 8*maxNotesFetched*(index.MaxNotes*4/3+256)

// FetchIndexes reads every source's index and signature, the first half of Check.
func FetchIndexes(ctx context.Context, cfg Config) (*Fetched, error) {
	srcs, _, err := cfg.sources()
	if err != nil {
		return nil, err
	}
	cl, err := cfg.Client()
	if err != nil {
		return nil, err
	}
	max, timeout := cfg.MaxBytes, cfg.Timeout
	if max <= 0 {
		max = MaxIndex
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	out := &Fetched{}
	for _, u := range srcs {
		fs := FetchedSource{URL: u.String()}
		data, sig, err := fetchOne(ctx, cl, u, max, timeout)
		if err != nil {
			fs.Error = err.Error()
		} else {
			fs.Index, fs.Sig = data, sig
			fs.Notes, fs.NotesErrors = fetchNotes(ctx, cl, u, data, timeout)
		}
		out.Sources = append(out.Sources, fs)
	}
	return out, nil
}

// ReadFetched reads the file FetchIndexes' output was written to, bounded.
func ReadFetched(path string) (*Fetched, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, &Error{ErrFetch, "the fetched indexes can't be read: " + err.Error()}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFetchedFile+1))
	if err != nil {
		return nil, &Error{ErrFetch, "the fetched indexes can't be read: " + err.Error()}
	}
	if len(b) > maxFetchedFile {
		return nil, &Error{ErrFetch, "the fetched indexes file is over its size limit"}
	}
	var fd Fetched
	if err := json.Unmarshal(b, &fd); err != nil {
		return nil, &Error{ErrFetch, "the fetched indexes file isn't what the fetch writes: " + err.Error()}
	}
	return &fd, nil
}

// lookup finds a source's entry, or says it has none.
func (f *Fetched) lookup(url string, max int64) (data []byte, sig string, err error) {
	for _, s := range f.Sources {
		if s.URL != url {
			continue
		}
		switch {
		case s.Error != "":
			return nil, "", fmt.Errorf("%s", s.Error)
		case int64(len(s.Index)) > max:
			return nil, "", fmt.Errorf("the index is over the %d bytes allowed", max)
		case len(s.Sig) > MaxSignature:
			return nil, "", fmt.Errorf("the signature is over the %d bytes allowed", MaxSignature)
		}
		return s.Index, s.Sig, nil
	}
	return nil, "", fmt.Errorf("no index was fetched for this source")
}

// ReadIndexFile reads a staged index and its signature (path and path+".minisig") as the one source
// of a check, named file:///<name>: an offline box hears of a release the same way, through the same
// verification, the rollback protection and the expiry (A-1521). It returns the fetched set and the
// source name to give the check. The release notes the index names are read from beside it, when
// they are staged there (A-2473).
func ReadIndexFile(path string) (*Fetched, string, error) {
	rd := func(p string, max int64) ([]byte, error) {
		f, err := os.Open(p)
		if err != nil {
			return nil, &Error{ErrFetch, "the staged index can't be read: " + err.Error()}
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, max+1))
		if err != nil {
			return nil, &Error{ErrFetch, "the staged index can't be read: " + err.Error()}
		}
		if int64(len(b)) > max {
			return nil, &Error{ErrFetch, fmt.Sprintf("%s is over the %d bytes allowed", p, max)}
		}
		return b, nil
	}
	data, err := rd(path, MaxIndex)
	if err != nil {
		return nil, "", err
	}
	sig, err := rd(path+".minisig", MaxSignature)
	if err != nil {
		return nil, "", err
	}
	src := "file:///" + filepath.Base(path)
	u, err := url.Parse(src)
	if err != nil {
		return nil, "", &Error{ErrConfig, "the staged index's name isn't usable: " + err.Error()}
	}
	notes, nerrs := readStagedNotes(filepath.Dir(path), data)
	return &Fetched{Sources: []FetchedSource{{URL: u.String(), Index: data, Sig: string(sig), Notes: notes, NotesErrors: nerrs}}}, src, nil
}

// notesFor is the notes a source's fetch brought back.
func (f *Fetched) notesFor(url string) (map[string][]byte, map[string]string) {
	for _, s := range f.Sources {
		if s.URL == url {
			return s.Notes, s.NotesErrors
		}
	}
	return nil, nil
}
