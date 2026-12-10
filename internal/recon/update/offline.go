package update

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/usb"
)

// The offline routes (update-flow-design.md, "Offline routes"; A-1521). A box with no route to a mirror
// is given a release by upload, over the API in chunks or from the CLI's stdin, or from a USB stick; an
// index goes in the same ways, so such a box still hears of a security release. Every route ends in the
// staging directory, and from there is an install of a file.

const (
	// maxChunk is the most one upload call carries, decoded. Eight MiB is under the API's body cap
	// once it is base64.
	maxChunk = 8 << 20
	// maxStaging is the staging quota: the dataset is one gigabyte.
	maxStaging   = box.MaxReleaseBytes
	maxIndexFile = 1 << 20
	maxSigFile   = 8 << 10
	partPrefix   = ".upload-"
	metaPrefix   = ".meta-"
	indexName    = "index.json"
	indexSigName = "index.json.minisig"
)

// ErrUploadCode is the code of an upload that was refused.
const errUpload = "E-UPDATE-UPLOAD"

var uploadName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,200}\.fwi|[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\.notes|index\.json|index\.json\.minisig)$`)

func (s *Subsystem) quota() int64 {
	if s.o.StagingQuota > 0 {
		return s.o.StagingQuota
	}
	return maxStaging
}

func upArg(arg, f string, a ...any) error {
	return badArg(arg, errUpload, f, a...)
}

func upRefused(f string, a ...any) error {
	return refused(errUpload, f, a...)
}

func uploadErr(f string, a ...any) error {
	return fmt.Errorf("%s: %s", errUpload, fmt.Sprintf(f, a...))
}

// stagedMeta is where a staged file came from, kept beside it (a sidecar the staging listing reads, so
// listing runs no program).
type stagedMeta struct {
	Source  string    `json:"source"`
	By      string    `json:"by,omitempty"`
	Time    time.Time `json:"time"`
	Version string    `json:"version,omitempty"`
	SHA256  string    `json:"sha256,omitempty"`
	Signer  string    `json:"signer,omitempty"`
}

func (s *Subsystem) metaPath(name string) string {
	return filepath.Join(s.o.Staging, metaPrefix+name+".json")
}

func (s *Subsystem) writeMeta(name string, m stagedMeta) {
	b, _ := json.Marshal(m)
	if err := os.WriteFile(s.metaPath(name), b, 0o600); err != nil {
		s.o.Log.Warn("update: the record of where a staged file came from can't be written", "file", name, "error", err)
	}
}

func (s *Subsystem) readMeta(name string) (stagedMeta, bool) {
	b, err := os.ReadFile(s.metaPath(name))
	if err != nil {
		return stagedMeta{}, false
	}
	var m stagedMeta
	return m, json.Unmarshal(b, &m) == nil
}

// stagingUsed is the bytes in staging that are files: staged releases, indexes and partial uploads.
func (s *Subsystem) stagingUsed() int64 {
	ents, err := os.ReadDir(s.o.Staging)
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range ents {
		if e.Type().IsRegular() && !strings.HasPrefix(e.Name(), metaPrefix) {
			if fi, err := e.Info(); err == nil {
				n += fi.Size()
			}
		}
	}
	return n
}

// uploadFor returns the cap on a file of this name.
func uploadCap(name string) int64 {
	switch name {
	case indexName:
		return maxIndexFile
	case indexSigName:
		return maxSigFile
	}
	if strings.HasSuffix(name, ".notes") {
		return index.MaxNotes
	}
	return maxStaging
}

// upload takes one chunk of a file. Offset 0 starts the file again; any other offset must be where the
// partial file ends, so a client that lost a reply asks where it is (the refusal says) and goes on from
// there. A release is refused as soon as its first 16 bytes are not a release's, and again the moment
// it holds its whole header and none of that header's signatures is by a key the box trusts: nothing
// past a bad header is read. done=yes closes the file and verifies it whole.
func (s *Subsystem) upload(ctx context.Context, env *recon.ActionEnv, args map[string]any) (map[string]any, error) {
	name, _ := args["name"].(string)
	if !uploadName.MatchString(name) {
		return nil, upArg("name", "name %q: must be a release file's name ending in .fwi, its notes file ending in .notes, or index.json or index.json.minisig", name)
	}
	var offset int64
	switch v := args["offset"].(type) {
	case nil:
	case float64:
		offset = int64(v)
	case int64:
		offset = v
	case int:
		offset = int64(v)
	case json.Number:
		offset, _ = v.Int64()
	default:
		return nil, upArg("offset", "offset: must be a number of bytes")
	}
	if offset < 0 {
		return nil, upArg("offset", "offset: can't be negative")
	}
	done, _ := args["done"].(bool)
	text, _ := args["data"].(string)
	if base64.StdEncoding.DecodedLen(len(text)) > maxChunk+2 {
		return nil, upArg("data", "data: a chunk is at most %d bytes", maxChunk)
	}
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, upArg("data", "data: must be base64")
	}
	if len(data) > maxChunk {
		return nil, upArg("data", "data: a chunk is at most %d bytes", maxChunk)
	}
	if len(data) == 0 && !done {
		return nil, upArg("data", "data: a chunk with no bytes sends nothing: send the file, or done=yes to close it")
	}

	s.upMu.Lock()
	defer s.upMu.Unlock()
	part := filepath.Join(s.o.Staging, partPrefix+name+".part")
	var have int64
	if fi, err := os.Lstat(part); err == nil && fi.Mode().IsRegular() {
		have = fi.Size()
	}
	if offset == 0 {
		if have > 0 || done && len(data) == 0 {
			os.Remove(part)
		}
		have = 0
	} else if offset != have {
		return nil, upArg("offset", "the partial %s is %d bytes here, not %d: send from offset %d", name, have, offset, have)
	}
	limit := uploadCap(name)
	if have+int64(len(data)) > limit {
		os.Remove(part)
		return nil, upRefused("%s would be %d bytes, over the %d a file of this kind may be: the partial file is deleted", name, have+int64(len(data)), limit)
	}
	if used, q := s.stagingUsed(), s.quota(); used+int64(len(data)) > q {
		return nil, upRefused("staging holds %d bytes and this would take it over %d: remove a staged file first (remove-staged)", used, q)
	}
	if offset == 0 {
		// A release is refused on its first bytes, before a second chunk is asked for.
		if strings.HasSuffix(name, ".fwi") && len(data) >= release.HeaderSize {
			if _, err := release.ReadFormat(data[:release.HeaderSize]); err != nil {
				return nil, upArg("data", "%v: this is not a release file", err)
			}
		}
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, uploadErr("%v", err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(part)
		return nil, uploadErr("the chunk can't be written, so the partial file is deleted: %v", errors.Join(werr, cerr))
	}
	size := have + int64(len(data))

	var version, signer string
	if strings.HasSuffix(name, ".fwi") && (size >= release.PayloadOffset && have < release.PayloadOffset || done) {
		out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "verify", "-header", part)
		if err != nil {
			os.Remove(part)
			return nil, uploadErr("%s: the partial file is deleted", failReason(err, errOut))
		}
		var h struct {
			Complete bool   `json:"complete"`
			Signer   string `json:"signer"`
			Version  string `json:"version"`
		}
		if json.Unmarshal(out, &h) != nil {
			os.Remove(part)
			return nil, uploadErr("fw-update verify -header printed something that isn't its answer")
		}
		if !h.Complete && done {
			os.Remove(part)
			return nil, uploadErr("%s ends at %d bytes, inside the header of a release: the partial file is deleted", name, size)
		}
		version, signer = h.Version, h.Signer
	}
	if !done {
		return map[string]any{"name": name, "size": size, "next-offset": size}, nil
	}

	// Closed: the whole of it is checked, then it is staged under its name.
	if strings.HasSuffix(name, ".fwi") {
		if _, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "verify", part); err != nil {
			os.Remove(part)
			return nil, uploadErr("E-UPDATE-VERIFY: %s: the file is deleted", failReason(err, errOut))
		}
	}
	sum, err := fileSum(part)
	if err != nil {
		os.Remove(part)
		return nil, uploadErr("%v", err)
	}
	final := filepath.Join(s.o.Staging, name)
	if err := os.Rename(part, final); err != nil {
		os.Remove(part)
		return nil, uploadErr("%v", err)
	}
	s.writeMeta(name, stagedMeta{Source: "upload", By: byOf(env), Time: s.o.Now(), Version: version, SHA256: sum, Signer: signer})
	return map[string]any{"name": name, "size": size, "sha256": sum, "version": version, "signer": signer, "staged": true}, nil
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

// removeStaged deletes a staged file, its partial upload and its record. A file an install is using
// can't be removed.
func (s *Subsystem) removeStaged(name string) (map[string]any, error) {
	if !uploadName.MatchString(name) {
		return nil, badArg("name", "E-UPDATE-13", "name %q: must be a staged file's name", name)
	}
	s.mu.Lock()
	s.loadFlow()
	in := s.flow.Install
	inUse := in != nil && in.File == name && !slices.Contains([]string{StIdle, StFailed, ""}, in.State)
	s.mu.Unlock()
	if inUse {
		return nil, &stateError{"E-UPDATE-BUSY", name + " is in use by an update that is " + in.State + ": cancel it first"}
	}
	s.upMu.Lock()
	defer s.upMu.Unlock()
	var removed []string
	for _, p := range []string{filepath.Join(s.o.Staging, name), filepath.Join(s.o.Staging, partPrefix+name+".part"), s.metaPath(name)} {
		if fi, err := os.Lstat(p); err == nil && (fi.Mode().IsRegular()) {
			if err := os.Remove(p); err != nil {
				return nil, err
			}
			removed = append(removed, filepath.Base(p))
		}
	}
	if len(removed) == 0 {
		return nil, badArg("name", "E-UPDATE-13", "%s isn't staged", name)
	}
	return map[string]any{"removed": name}, nil
}

// scanUSB lists the release files on the USB volumes, through fw-update, which is root's and does the
// mounting.
func (s *Subsystem) scanUSB(ctx context.Context) (map[string]any, error) {
	out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "usb", "list")
	if err != nil {
		return nil, errors.New(failReason(err, errOut))
	}
	var vols []usb.Volume
	if err := json.Unmarshal(out, &vols); err != nil {
		return nil, fmt.Errorf("fw-update usb list printed something that isn't its answer: %w", err)
	}
	var lines []string
	for _, v := range vols {
		if v.Error != "" {
			lines = append(lines, fmt.Sprintf("usb:%s: %s", v.Dev, v.Error))
			continue
		}
		if len(v.Files) == 0 {
			lines = append(lines, fmt.Sprintf("usb:%s (%s): no release file or index", v.Dev, v.FS))
		}
		for _, f := range v.Files {
			lines = append(lines, fmt.Sprintf("usb:%s/%s, %d bytes", v.Dev, f.Name, f.Size))
		}
	}
	return map[string]any{"volumes": lines}, nil
}

var usbRef = regexp.MustCompile(`^usb:([a-z][a-z0-9]{1,30})/(.+)$`)

// fromUSB copies install file=usb:<dev>/<name> into staging, and returns the staged name.
func (s *Subsystem) fromUSB(ctx context.Context, ref, by string) (string, error) {
	m := usbRef.FindStringSubmatch(ref)
	if m == nil || !usb.ValidName(m[2]) || !strings.HasSuffix(m[2], ".fwi") {
		return "", badArg("file", "E-UPDATE-USB", "file %q: must be usb:<device>/<release file>, such as usb:sdb1/flintwall-1.1.0-x86_64.fwi (scan-usb lists them)", ref)
	}
	out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "usb", "copy", m[1], m[2])
	if err != nil {
		return "", errors.New(failReason(err, errOut))
	}
	_ = out
	s.writeMeta(m[2], stagedMeta{Source: "usb " + m[1], By: by, Time: s.o.Now()})
	return m[2], nil
}

// stagedRows are the staging directory for status: each file with its size, where it came from and the
// version its signed header says, if it was checked on the way in.
func (s *Subsystem) stagedRows() []string {
	ents, err := os.ReadDir(s.o.Staging)
	if err != nil {
		return []string{}
	}
	rows := []string{}
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !uploadName.MatchString(n) {
			if e.Type().IsRegular() && strings.HasPrefix(n, partPrefix) {
				if fi, err := e.Info(); err == nil {
					rows = append(rows, fmt.Sprintf("%s: an upload in progress, %d bytes so far", strings.TrimSuffix(strings.TrimPrefix(n, partPrefix), ".part"), fi.Size()))
				}
			}
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		l := fmt.Sprintf("%s: %d bytes", n, fi.Size())
		if m, ok := s.readMeta(n); ok {
			l += ", from " + m.Source
			if m.Version != "" {
				l += ", version " + m.Version
			}
			l += ", " + rfc(m.Time)
		} else {
			l += ", put there by hand, not checked until it is installed or verified"
		}
		rows = append(rows, l)
	}
	return rows
}
