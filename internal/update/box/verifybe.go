package box

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/payload"
)

// The file list of each version this box installed is kept beside the other update state, so
// `verify deep` can compare a boot environment with the release it came from. The list is the
// release's own first member, whose hash the signed manifest covers, so it was the signer's when it
// was kept (A-1522).
const fileListDir = "be-files"

// ErrNoList is a boot environment installed with no list kept, such as the first one the installer made.
var ErrNoList = errors.New("no file list was kept for this version")

func (u *Updater) listPath(be string) string { return u.P.state(filepath.Join(fileListDir, be)) }

// keepFileList keeps the release's list, read from the payload, on the state dataset.
func (u *Updater) keepFileList(be string, payloadR io.Reader) error {
	b, err := payload.ReadListBytes(payloadR)
	if err != nil {
		return fmt.Errorf("the release's file list: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(u.listPath(be)), 0o700); err != nil {
		return err
	}
	return writeFile(u.listPath(be), b, 0o600)
}

// VerifyResult is what verify deep found.
type VerifyResult struct {
	BE       string   `json:"be"`
	Deep     bool     `json:"deep"`
	Listed   int      `json:"listed"`         // entries in the list checked
	Problems []string `json:"problems"`       // each difference, capped
	Diff     []string `json:"diff,omitempty"` // zfs diff against the image's snapshot, when no list was kept
	NoList   string   `json:"no-list,omitempty"`
	Capped   bool     `json:"capped,omitempty"`
}

// MaxProblems bounds what verify lists: a tree that is wholly wrong need not be wholly printed.
const MaxProblems = 200

// VerifyBE compares a boot environment with the file list of its release. A version with no list says
// so, and is still compared with the snapshot the image made of it, so a change since is shown. The
// running boot environment is mounted a second time, read only, so the check sees the dataset and
// not what is mounted over it.
func (u *Updater) VerifyBE(ctx context.Context, name string, deep bool) (*VerifyResult, error) {
	if name == "" {
		running, err := u.P.Running()
		if err != nil {
			return nil, err
		}
		name = filepath.Base(running)
	}
	ds := bootenv.Dataset(name)
	if !u.ZFS.Exists(ds) {
		return nil, fmt.Errorf("no boot environment %s", name)
	}
	res := &VerifyResult{BE: name, Deep: deep, Problems: []string{}}
	b, err := os.ReadFile(u.listPath(name))
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		res.NoList = "no file list was kept for " + name + " (the image the installer made has none)"
		snap := ds + "@image"
		if u.ZFS.Exists(snap) {
			if d, err := u.ZFS.Diff(snap); err == nil {
				if len(d) > MaxProblems {
					d, res.Capped = d[:MaxProblems], true
				}
				res.Diff = d
			} else {
				res.NoList += "; zfs diff failed: " + err.Error()
			}
		} else {
			res.NoList += ", and the dataset has no @image snapshot to compare with"
		}
		return res, nil
	}
	list, err := payload.ParseList(strings.NewReader(string(b)))
	if err != nil {
		return nil, fmt.Errorf("the kept file list of %s can't be read: %w", name, err)
	}
	dir, unmount, err := u.Sys.MountBE(ds)
	if err != nil {
		return nil, err
	}
	defer func() {
		if uerr := unmount(); uerr != nil {
			u.logf("couldn't unmount %s after verify: %v", ds, uerr)
		}
	}()
	probs, err := payload.Verify(dir, list, deep)
	if err != nil {
		return nil, err
	}
	for _, p := range probs {
		if len(res.Problems) >= MaxProblems {
			res.Capped = true
			break
		}
		res.Problems = append(res.Problems, p.String())
	}
	res.Listed = len(list)
	return res, nil
}
