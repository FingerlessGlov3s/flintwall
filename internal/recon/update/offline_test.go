package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/release"
)

// fakeRelease is n bytes that start as a release does. The signature is fw-update's to judge, and the
// stand-in below judges it by a flag.
func fakeRelease(n int) []byte {
	b := make([]byte, n)
	copy(b, release.Magic)
	binary.BigEndian.PutUint16(b[8:], release.Format)
	for i := release.HeaderSize; i < n; i++ {
		b[i] = byte(i * 13)
	}
	return b
}

// offEnv is an install environment whose fw-update also verifies headers and reads USB volumes.
type offEnv struct {
	*env
	s   *sim
	mu  sync.Mutex
	seq []string // the verbs fw-update was asked, in order, with the interesting flag
	// badHeader makes verify -header refuse (no trusted key signed it), badFile makes the full verify.
	badHeader, badFile bool
	usbList            string
	usbFail            string
	usbFiles           map[string][]byte
	copies             int
}

func newOffEnv(t *testing.T) *offEnv {
	e, s := installEnv(t)
	o := &offEnv{env: e, s: s, usbFiles: map[string][]byte{}}
	inner := e.fw.ext
	e.fw.ext = func(ctx context.Context, a []string) ([]byte, []byte, error, bool) {
		switch a[0] {
		case "verify":
			o.mu.Lock()
			defer o.mu.Unlock()
			if len(a) == 3 && a[1] == "-header" {
				o.seq = append(o.seq, "verify-header")
				if o.badHeader {
					return nil, []byte("fw-update: E-UPDATE-KEY: no signature from a trusted key passed: key AAAAAAAAAAAAAAAA isn't trusted here\n"), errors.New("exit status 1"), true
				}
				fi, err := os.Stat(a[2])
				if err != nil {
					return nil, []byte(err.Error()), err, true
				}
				if fi.Size() < release.PayloadOffset {
					return []byte(`{"complete":false}`), nil, nil, true
				}
				return []byte(`{"complete":true,"signer":"0123456789ABCDEF (project)","version":"1.1.0","channel":"testing"}`), nil, nil, true
			}
			o.seq = append(o.seq, "verify")
			if o.badFile {
				return nil, []byte("fw-update: E-UPDATE-PAYLOAD: the payload's hash isn't the manifest's\n"), errors.New("exit status 1"), true
			}
			return []byte(`{"signer":"0123456789ABCDEF (project)","manifest":"version=1.1.0","preflight":[]}`), nil, nil, true
		case "usb":
			o.mu.Lock()
			defer o.mu.Unlock()
			if a[1] == "copy" {
				o.copies++
			}
			if o.usbFail != "" {
				return nil, []byte("fw-update: " + o.usbFail + "\n"), errors.New("exit status 1"), true
			}
			if a[1] == "list" {
				return []byte(o.usbList), nil, nil, true
			}
			if a[1] == "copy" {
				b, ok := o.usbFiles[a[2]+"/"+a[3]]
				if !ok {
					return nil, []byte("fw-update: E-UPDATE-USB: " + a[3] + " isn't on " + a[2] + "\n"), errors.New("exit status 1"), true
				}
				os.WriteFile(filepath.Join(e.sub.o.Staging, a[3]), b, 0o600)
				return []byte(`{"name":"` + a[3] + `"}`), nil, nil, true
			}
		}
		return inner(ctx, a)
	}
	return o
}

func (o *offEnv) verbs() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.Join(o.seq, ",")
}

func chunk(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (o *offEnv) up(name string, offset int64, data []byte, done bool) (map[string]any, error) {
	return o.action("upload", map[string]any{"name": name, "offset": float64(offset), "data": chunk(data), "done": done})
}

// A release goes up in chunks: the header is checked once, when it is whole, and the whole file at the
// end; it is staged under its name with a record of where it came from, and shows in status.
func TestUploadInChunks(t *testing.T) {
	o := newOffEnv(t)
	body := fakeRelease(release.PayloadOffset + 100_000)
	name := "up-1.1.0-x86_64.fwi"
	// 3 chunks: the first short of the header, the second across it, the last closes.
	cuts := []int{50_000, 120_000, len(body)}
	prev := 0
	var res map[string]any
	for i, c := range cuts {
		var err error
		res, err = o.up(name, int64(prev), body[prev:c], i == len(cuts)-1)
		if err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
		if i < len(cuts)-1 {
			if res["next-offset"] != int64(c) {
				t.Fatalf("next-offset %v after %d", res["next-offset"], c)
			}
			if _, err := os.Stat(filepath.Join(o.sub.o.Staging, name)); err == nil {
				t.Fatal("staged before it was closed")
			}
		}
		prev = c
	}
	if o.verbs() != "verify-header,verify-header,verify" {
		// once as the header became whole, once more at the close for its version, then the whole file
		t.Fatalf("fw-update was asked %s", o.verbs())
	}
	sum := sha256.Sum256(body)
	if res["sha256"] != hex.EncodeToString(sum[:]) || res["staged"] != true || res["version"] != "1.1.0" {
		t.Fatalf("%+v", res)
	}
	got, _ := os.ReadFile(filepath.Join(o.sub.o.Staging, name))
	if !bytes.Equal(got, body) {
		t.Fatal("the staged file is not the one sent")
	}
	if _, err := os.Stat(filepath.Join(o.sub.o.Staging, partPrefix+name+".part")); err == nil {
		t.Error("the partial file is still there")
	}
	rows, _ := o.status()["staged-files"].([]string)
	if len(rows) != 2 || !strings.Contains(rows[0], "put there by hand") || !strings.Contains(rows[1], name) || !strings.Contains(rows[1], "from upload") || !strings.Contains(rows[1], "version 1.1.0") {
		t.Errorf("status %q", rows)
	}
	// And it can be installed as a file.
	if _, err := o.action("install", map[string]any{"file": name, "prepare": true}); err != nil {
		t.Fatal(err)
	}
	o.wait()
	if o.state() != StPrepared {
		t.Fatalf("state %s", o.state())
	}
}

// A wrong offset is refused with where the box has the file to; the right one carries on; offset 0
// starts again. Each refusal leaves the partial file exactly as it was.
func TestUploadOffsets(t *testing.T) {
	o := newOffEnv(t)
	body := fakeRelease(30_000)
	name := "r.fwi"
	if _, err := o.up(name, 0, body[:10_000], false); err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(o.sub.o.Staging, partPrefix+name+".part")
	for _, off := range []int64{5_000, 10_001, 20_000} {
		_, err := o.up(name, off, body[10_000:20_000], false)
		if err == nil || !strings.Contains(err.Error(), "E-UPDATE-UPLOAD") || !strings.Contains(err.Error(), "send from offset 10000") {
			t.Errorf("offset %d: %v", off, err)
		}
		if fi, _ := os.Stat(part); fi == nil || fi.Size() != 10_000 {
			t.Fatalf("a refused chunk changed the partial file")
		}
	}
	// The right offset (control).
	if _, err := o.up(name, 10_000, body[10_000:20_000], false); err != nil {
		t.Fatalf("the right offset: %v", err)
	}
	// Offset 0 begins again.
	if _, err := o.up(name, 0, body[:5_000], false); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(part); fi.Size() != 5_000 {
		t.Errorf("offset 0 left %d bytes", fi.Size())
	}
	// A non-zero offset with nothing there at all.
	if _, err := o.up("other.fwi", 7, body[:10], false); err == nil || !strings.Contains(err.Error(), "0 bytes here") {
		t.Errorf("%v", err)
	}
}

func TestUploadRefusesWhatIsNotARelease(t *testing.T) {
	o := newOffEnv(t)
	bad := fakeRelease(8_000)
	bad[0] = 'X'
	if _, err := o.up("r.fwi", 0, bad, false); err == nil || !strings.Contains(err.Error(), "not a release file") {
		t.Fatalf("%v", err)
	}
	wrongFormat := fakeRelease(8_000)
	wrongFormat[9] = 9
	if _, err := o.up("r.fwi", 0, wrongFormat, false); err == nil || !strings.Contains(err.Error(), "format") {
		t.Fatalf("%v", err)
	}
	if ents, _ := os.ReadDir(o.sub.o.Staging); len(ents) != 1 /* flintwall-1.1.0 staged by installEnv */ {
		t.Errorf("a refused first chunk left %d files in staging", len(ents)-1)
	}
	if o.verbs() != "" {
		t.Errorf("fw-update was run for a first chunk that was not a release: %s", o.verbs())
	}
	// Control: the same bytes with the magic right go in.
	if _, err := o.up("r.fwi", 0, fakeRelease(8_000), false); err != nil {
		t.Fatal(err)
	}
}

// A header no trusted key signed ends the upload where the header is whole: the partial file is gone,
// and the next chunk finds nothing to append to.
func TestUploadRefusesAnUnsignedHeader(t *testing.T) {
	o := newOffEnv(t)
	body := fakeRelease(release.PayloadOffset + 50_000)
	o.badHeader = true
	if _, err := o.up("r.fwi", 0, body[:60_000], false); err != nil {
		t.Fatalf("a header not yet whole is no verdict: %v", err)
	}
	_, err := o.up("r.fwi", 60_000, body[60_000:100_000], false)
	if err == nil || !strings.Contains(err.Error(), "E-UPDATE-KEY") || !strings.Contains(err.Error(), "deleted") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(o.sub.o.Staging, partPrefix+"r.fwi.part")); err == nil {
		t.Error("the partial file of an unsigned release is still there")
	}
	if _, err := o.up("r.fwi", 100_000, body[100_000:], false); err == nil || !strings.Contains(err.Error(), "0 bytes here") {
		t.Errorf("a later chunk of the refused file: %v", err)
	}
	// Control: the same bytes with a signed header are taken to the end.
	o.badHeader = false
	if _, err := o.up("r2.fwi", 0, body[:60_000], false); err != nil {
		t.Fatal(err)
	}
	if _, err := o.up("r2.fwi", 60_000, body[60_000:], true); err != nil {
		t.Fatalf("the signed file: %v", err)
	}
	// And a whole file that fw-update refuses is deleted, not staged.
	o.badFile = true
	if _, err := o.up("r3.fwi", 0, body, true); err == nil || !strings.Contains(err.Error(), "E-UPDATE-PAYLOAD") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(o.sub.o.Staging, "r3.fwi")); err == nil {
		t.Error("a file fw-update refused was staged")
	}
}

func TestUploadRefusals(t *testing.T) {
	o := newOffEnv(t)
	good := map[string]any{"name": "r.fwi", "offset": float64(0), "data": chunk(fakeRelease(100))}
	cases := map[string]struct {
		mut  func(map[string]any)
		want string
	}{
		"a path in the name":      {func(a map[string]any) { a["name"] = "../r.fwi" }, "must be a release file's name"},
		"not a release name":      {func(a map[string]any) { a["name"] = "r.sh" }, "must be a release file's name"},
		"no name":                 {func(a map[string]any) { delete(a, "name") }, "must be a release file's name"},
		"a hidden name":           {func(a map[string]any) { a["name"] = ".upload-x.fwi" }, "must be a release file's name"},
		"a negative offset":       {func(a map[string]any) { a["offset"] = float64(-1) }, "negative"},
		"an offset that is text":  {func(a map[string]any) { a["offset"] = "zero" }, "number of bytes"},
		"data that is not base64": {func(a map[string]any) { a["data"] = "!!!" }, "base64"},
		"an empty chunk":          {func(a map[string]any) { a["data"] = "" }, "no bytes"},
		"a chunk over 8 MiB":      {func(a map[string]any) { a["data"] = chunk(make([]byte, maxChunk+1)) }, "at most"},
	}
	for name, tc := range cases {
		a := map[string]any{}
		for k, v := range good {
			a[k] = v
		}
		tc.mut(a)
		if _, err := o.action("upload", a); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
	}
	if _, err := o.action("upload", good); err != nil {
		t.Fatalf("the good call: %v", err)
	}
}

// Staging has a quota: an upload that would pass it is refused before it writes, and a file that grows
// past what its kind may be (an index is 1 MiB) is deleted.
func TestUploadQuotas(t *testing.T) {
	o := newOffEnv(t)
	o.sub.o.StagingQuota = 50_000
	if _, err := o.up("a.fwi", 0, fakeRelease(30_000), false); err != nil {
		t.Fatal(err)
	}
	if _, err := o.up("b.fwi", 0, fakeRelease(30_000), false); err == nil || !strings.Contains(err.Error(), "over 50000") {
		t.Fatalf("%v", err)
	}
	// remove-staged makes room.
	if _, err := o.action("remove-staged", map[string]any{"name": "a.fwi"}); err != nil {
		t.Fatal(err)
	}
	o.action("remove-staged", map[string]any{"name": "flintwall-1.1.0-x86_64.fwi"})
	if _, err := o.up("b.fwi", 0, fakeRelease(30_000), false); err != nil {
		t.Fatalf("after removing: %v", err)
	}
	// An index over its cap.
	o.sub.o.StagingQuota = 0
	if _, err := o.up(indexName, 0, make([]byte, 600_000), false); err != nil {
		t.Fatal(err)
	}
	if _, err := o.up(indexName, 600_000, make([]byte, 500_000), false); err == nil || !strings.Contains(err.Error(), "partial file is deleted") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(o.sub.o.Staging, partPrefix+indexName+".part")); err == nil {
		t.Error("an over-size index left a partial")
	}
}

func TestRemoveStaged(t *testing.T) {
	o := newOffEnv(t)
	name := "flintwall-1.1.0-x86_64.fwi"
	if _, err := o.up("up.fwi", 0, fakeRelease(90_000)[:500], false); err != nil {
		t.Fatal(err)
	}
	if _, err := o.up("up.fwi", 500, fakeRelease(90_000)[500:], true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../x.fwi", "x.txt", ""} {
		if _, err := o.action("remove-staged", map[string]any{"name": bad}); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if _, err := o.action("remove-staged", map[string]any{"name": "nope.fwi"}); err == nil || !strings.Contains(err.Error(), "isn't staged") {
		t.Errorf("%v", err)
	}
	// A file an update in progress is using is not removed; control: once it is cancelled it is.
	if _, err := o.action("install", map[string]any{"file": name, "prepare": true}); err != nil {
		t.Fatal(err)
	}
	o.wait()
	if _, err := o.action("remove-staged", map[string]any{"name": name}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Errorf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(o.sub.o.Staging, name)); err != nil {
		t.Error("a file in use was removed")
	}
	if _, err := o.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := o.action("remove-staged", map[string]any{"name": name}); err != nil {
		t.Fatalf("after the cancel: %v", err)
	}
	// Removing the uploaded file takes its record with it.
	if _, err := o.action("remove-staged", map[string]any{"name": "up.fwi"}); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(o.sub.o.Staging); len(ents) != 0 {
		t.Errorf("%d entries left in staging", len(ents))
	}
}

// USB: scan-usb shows what fw-update found; install file=usb:... copies the file in and installs it,
// the history saying how; a bad reference, or a volume that won't give the file, changes nothing.
func TestUSBRoute(t *testing.T) {
	o := newOffEnv(t)
	o.usbList = `[{"dev":"sdb1","fs":"vfat","files":[{"name":"flintwall-1.2.0-x86_64.fwi","size":123},{"name":"index.json","size":9}]},{"dev":"sdc","error":"E-UPDATE-USB: sdc has no filesystem this box reads"}]`
	res, err := o.action("scan-usb", nil)
	if err != nil {
		t.Fatal(err)
	}
	vols, _ := res["volumes"].([]string)
	if len(vols) != 3 || vols[0] != "usb:sdb1/flintwall-1.2.0-x86_64.fwi, 123 bytes" || !strings.Contains(vols[2], "sdc") {
		t.Fatalf("%q", vols)
	}
	o.usbFiles["sdb1/flintwall-1.2.0-x86_64.fwi"] = fakeRelease(500)
	for _, bad := range []string{"usb:sdb1", "usb:/x.fwi", "usb:../sda/x.fwi", "usb:sdb1/../x.fwi", "usb:sdb1/notes.txt", "usb:sdb1/index.json", "usb:SDB1/x.fwi"} {
		if _, err := o.action("install", map[string]any{"file": bad, "prepare": true}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-USB") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if o.state() != StIdle {
		t.Fatalf("a bad reference moved the machine to %s", o.state())
	}
	if o.copies != 0 {
		t.Fatalf("a bad reference still ran %d copies", o.copies)
	}
	if _, err := o.action("install", map[string]any{"file": "usb:sdb1/gone.fwi", "prepare": true}); err == nil || !strings.Contains(err.Error(), "isn't on sdb1") {
		t.Errorf("%v", err)
	}
	// Control: the right reference.
	var seen []recon.ActionProgress
	ae := o.ae()
	ae.User = "alice"
	rctx := recon.WithReport(recon.WithActionEnv(context.Background(), ae), func(p recon.ActionProgress) { seen = append(seen, p) })
	if _, err := o.sub.Action(rctx, system.UpdatePath, "install", nil, "", map[string]any{"file": "usb:sdb1/flintwall-1.2.0-x86_64.fwi", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0].Done != 0 || seen[1].Done != 1 || seen[1].Total != 1 || seen[1].Unit != "files" {
		t.Errorf("the copy from the USB volume reported %+v", seen)
	}
	o.wait()
	if o.state() != StPrepared {
		t.Fatalf("state %s", o.state())
	}
	in := o.sub.flow.Install
	if in.How != "usb" || in.File != "flintwall-1.2.0-x86_64.fwi" {
		t.Errorf("%+v", in)
	}
	if got := strings.Join(o.fw.called("install")[0], " "); !strings.Contains(got, "-how usb") {
		t.Errorf("%s", got)
	}
	rows, _ := o.status()["staged-files"].([]string)
	found := false
	for _, r := range rows {
		found = found || strings.Contains(r, "from usb sdb1")
	}
	if !found {
		t.Errorf("status %q", rows)
	}
	// No stick at all, said as fw-update says it.
	o.usbFail = "E-UPDATE-USB: no USB volume: nothing removable is attached"
	if _, err := o.action("scan-usb", nil); err == nil || !strings.Contains(err.Error(), "no USB volume") {
		t.Errorf("%v", err)
	}
}

// An index goes up like a release and is read by check file=, through the same verification: a good
// one offers its release, a changed byte, an unsigned one and an expired one each fail, and an index
// older than the last kept is refused. Each failure has the honest index beside it.
func TestOfflineIndex(t *testing.T) {
	o := newOffEnv(t)
	k := o.fwKey
	mkIndex := func(version int64, expires time.Time) ([]byte, string) {
		x := &index.Index{Format: index.Format, Version: version, Issued: issued, Expires: expires, Releases: []index.Release{rel("1.1.0", "security")}}
		data, err := x.Encode()
		if err != nil {
			t.Fatal(err)
		}
		sig, _ := index.Sign(data, x, k)
		return data, sig
	}
	put := func(data []byte, sig string) {
		for name, b := range map[string][]byte{indexName: data, indexSigName: []byte(sig)} {
			if _, err := o.up(name, 0, b, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Nothing staged yet.
	if _, err := o.action("check", map[string]any{"file": indexName}); err == nil || !strings.Contains(err.Error(), "isn't staged") {
		t.Fatalf("%v", err)
	}
	if _, err := o.action("check", map[string]any{"file": "other.json"}); err == nil || !strings.Contains(err.Error(), "index.json") {
		t.Fatalf("%v", err)
	}
	data, sig := mkIndex(5, issued.Add(index.Lifetime))
	put(data, sig)
	res, err := o.action("check", map[string]any{"file": indexName})
	if err != nil {
		t.Fatal(err)
	}
	if av, _ := res["available"].([]any); len(av) != 1 {
		t.Fatalf("%+v", res)
	}
	if _, ok := o.alarm(KindSecurity); !ok {
		t.Error("an offline index with a security release raised no update-security")
	}
	if got := o.fw.called("check"); len(got) != 1 || !strings.Contains(strings.Join(got[0], " "), "-index-file") || strings.Contains(strings.Join(got[0], " "), "-source") {
		t.Errorf("the check was run as %v", got)
	}
	// A byte changed.
	bad := append([]byte(nil), data...)
	bad[len(bad)/2] ^= 1
	put(bad, sig)
	if _, err := o.action("check", map[string]any{"file": indexName}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-SIG") {
		t.Errorf("a changed index: %v", err)
	}
	// An older index than the kept one (5): the version can't go down.
	old, osig := mkIndex(4, issued.Add(index.Lifetime))
	put(old, osig)
	if _, err := o.action("check", map[string]any{"file": indexName}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-OLD") {
		t.Errorf("an older index: %v", err)
	}
	// An expired one offers nothing.
	put(data, sig)
	o.advance(index.Lifetime + time.Hour)
	if _, err := o.action("check", map[string]any{"file": indexName}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-EXPIRED") {
		t.Errorf("an expired index: %v", err)
	}
}

// A-2473: release notes go up beside an index as <release>.notes, and check file= shows them, read
// through the same size and hash checks as fetched ones. Without the file the offer says the notes
// weren't fetched; a file of the wrong size or the wrong bytes is refused with the reason, and the right
// one is the control. No network family is involved: nothing is fetched.
func TestOfflineIndexTakesNotes(t *testing.T) {
	o := newOffEnv(t)
	good := []byte("Fixes the clock.\nNothing else changed.\n")
	sum := sha256.Sum256(good)
	r := rel("1.1.0", "bugfix")
	r.Notes, r.NotesSHA256, r.NotesSize = "flintwall-1.1.0-x86_64.notes", hex.EncodeToString(sum[:]), int64(len(good))
	x := &index.Index{Format: index.Format, Version: 5, Issued: issued, Expires: issued.Add(index.Lifetime), Releases: []index.Release{r}}
	data, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := index.Sign(data, x, o.fwKey)
	for name, b := range map[string][]byte{indexName: data, indexSigName: []byte(sig)} {
		if _, err := o.up(name, 0, b, true); err != nil {
			t.Fatal(err)
		}
	}
	offer := func() (string, string) {
		t.Helper()
		res, err := o.action("check", map[string]any{"file": indexName})
		if err != nil {
			t.Fatal(err)
		}
		av, _ := res["available"].([]any)
		if len(av) != 1 {
			t.Fatalf("%+v", res)
		}
		m, _ := av[0].(map[string]any)
		n, _ := m["notes"].(string)
		p, _ := m["notes-problem"].(string)
		return n, p
	}
	if n, p := offer(); n != "" || !strings.Contains(p, "weren't fetched") {
		t.Errorf("no notes staged: %q, %q", n, p)
	}
	// A wrong size, and the right size with other bytes, are shown as the reason.
	if _, err := o.up(r.Notes, 0, append(append([]byte{}, good...), "more\n"...), true); err != nil {
		t.Fatal(err)
	}
	if n, p := offer(); n != "" || !strings.Contains(p, "the index says") {
		t.Errorf("a wrong size: %q, %q", n, p)
	}
	if _, err := o.up(r.Notes, 0, []byte(strings.Repeat("x", len(good))), true); err != nil {
		t.Fatal(err)
	}
	if n, p := offer(); n != "" || !strings.Contains(p, "SHA-256") {
		t.Errorf("a wrong hash: %q, %q", n, p)
	}
	// The control: the right file.
	if _, err := o.up(r.Notes, 0, good, true); err != nil {
		t.Fatal(err)
	}
	if n, p := offer(); n != string(good) || p != "" {
		t.Errorf("the right notes: %q, %q", n, p)
	}
	// A notes file past the cap is refused as it goes up, and a name that is no notes file is too.
	if _, err := o.up(r.Notes, 0, make([]byte, index.MaxNotes+1), true); err == nil || !strings.Contains(err.Error(), "over the") {
		t.Errorf("an oversize notes file: %v", err)
	}
	if _, err := o.up("../x.notes", 0, good, true); err == nil {
		t.Error("a path in a notes name was accepted")
	}
	if n, _ := offer(); n != string(good) {
		t.Errorf("a refused upload changed the staged notes: %q", n)
	}
}
