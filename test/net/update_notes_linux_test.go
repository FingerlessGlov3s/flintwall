//go:build linux

package nettest

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/sign"
)

// A-2376 on a box: the release notes an index offers, through a real mirror. The release, its notes and the
// index are made by the release tooling itself (fw-release pack -notes, fw-release index), served by the lab's
// mirror from a namespace behind the WAN, and read by the real core and fw-update, on each family by its literal
// address. The unit tests (TestOffersCarryTheirNotes, TestHandedOverNotesAreChecked, TestPipeline) cover the same
// code on loopback.
//
//	good           the notes are shown in /system/update's available, the index states their size and hash (read
//	               from index.json, not from the box), and the mirror served them to this family's address
//	over notes-size the notes file is bigger than the index says: refused, the reason shown, and the bytes served
//	               beyond the size are never shown; the offer itself stays
//	hash differs    the file has the size the index says and other bytes: refused with the SHA-256 error shown
//	format 1 index  an index of format 1 (which has no size), and a format 2 index whose release has no size:
//	               the offer has no notes, and the box never asks the mirror for the file
//	good again      the control after the refusals: the same box and mirror, the notes restored, shown again
//
// The release is a real fw-release pack of a one-file tar, so the notes' hash is in the signed manifest too.

const notesFields = `product=flintwall
arch=x86_64
version=9.9.9
channel=testing
counter=5
released=2026-11-07T00:00:00Z
severity=bugfix
alpine=v3.24
kernel=6.18.60-0-lts
zfs=2.4.4
zbm-version=v3.1.0
zbm-zfs=2.4.0
zbm-sha256=abababababababababababababababababababababababababababababababab
pool-compat=openzfs-2.3-linux
schema=1
`

const notesGood = "What changed in this release.\n\n- The first change, for people to read.\n- A second change with a <tag> & an ampersand.\nNOTES-MARKER-GOOD\n"

// notesRelease is the release tooling's output in the mirror's directory.
type notesRelease struct {
	t       *testing.T
	bin     string // FLINTWALL_BIN
	dir     string // the mirror's directory
	scratch string // secrets and the pristine notes: never served
	fwi     string
	notes   string // the notes file's name beside the release
	idxSec  string
	keys    string // the key list the index tool checks the release against
	version int64 // the last index version written
}

func (n *notesRelease) rel(args ...string) string {
	n.t.Helper()
	out, err := exec.Command(filepath.Join(n.bin, "fw-release"), args...).CombinedOutput()
	if err != nil {
		n.t.Fatalf("fw-release %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// buildNotesRelease makes the release with its notes, and returns the index key's public half for the box to trust.
func buildNotesRelease(t *testing.T, dir string) (*notesRelease, string) {
	t.Helper()
	bin := os.Getenv("FLINTWALL_BIN")
	if _, err := os.Stat(filepath.Join(bin, "fw-release")); err != nil {
		prereq(t, "no fw-release in FLINTWALL_BIN: test/lab/run-net-tests.sh builds it")
	}
	n := &notesRelease{t: t, bin: bin, dir: dir, scratch: t.TempDir(),
		fwi: filepath.Join(dir, updFile), notes: strings.TrimSuffix(updFile, ".fwi") + ".notes"}
	s := func(name string) string { return filepath.Join(n.scratch, name) }
	n.idxSec = s("idx.sec")
	n.rel("keygen", n.idxSec, s("idx.pub"))
	n.rel("keygen", s("img.sec"), s("img.pub"))
	if err := os.WriteFile(s("fields"), []byte(notesFields), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s("notes"), []byte(notesGood), 0o644); err != nil {
		t.Fatal(err)
	}
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "sbin/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)})
	tw.WriteHeader(&tar.Header{Name: "sbin/init", Typeflag: tar.TypeReg, Mode: 0o755, Size: 4, ModTime: time.Unix(1700000000, 0)})
	tw.Write([]byte("init"))
	tw.Close()
	if err := os.WriteFile(s("rootfs.tar"), tb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	n.rel("pack", "-fields", s("fields"), "-rootfs", s("rootfs.tar"), "-key", s("img.sec"), "-notes", s("notes"), "-o", n.fwi)
	// The index tool checks the release as a box would, so it needs the image key's list.
	imgPub, err := os.ReadFile(s("img.pub"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := sign.ParsePublicKey(string(imgPub))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s("keys"), []byte("key="+k.String()+" roles=image,keychain channels=testing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	n.keys = s("keys")
	// pack writes the notes beside the release, where the index tool reads their size.
	if got, err := os.ReadFile(filepath.Join(dir, n.notes)); err != nil || string(got) != notesGood {
		t.Fatalf("fw-release pack did not write the notes beside the release: %v", err)
	}
	n.reindex()
	pub, err := os.ReadFile(s("idx.pub"))
	if err != nil {
		t.Fatal(err)
	}
	return n, string(pub)
}

// reindex puts the pristine notes back and writes the next index version with fw-release index. The box
// refuses an index version it has seen with other bytes, so each step is a new version.
func (n *notesRelease) reindex() {
	n.t.Helper()
	n.setNotes([]byte(notesGood))
	n.version++
	n.rel("index", "-version", strconv.FormatInt(n.version, 10), "-key", n.idxSec, "-o", n.dir, "-keys", n.keys, n.fwi)
}

// setNotes replaces the served notes file, after the index was written from the good one.
func (n *notesRelease) setNotes(b []byte) {
	n.t.Helper()
	if err := os.WriteFile(filepath.Join(n.dir, n.notes), b, 0o644); err != nil {
		n.t.Fatal(err)
	}
}

// readIndex reads index.json as the tool wrote it.
func (n *notesRelease) readIndex() *index.Index {
	n.t.Helper()
	b, err := os.ReadFile(filepath.Join(n.dir, "index.json"))
	if err != nil {
		n.t.Fatal(err)
	}
	var x index.Index
	if err := json.Unmarshal(b, &x); err != nil {
		n.t.Fatal(err)
	}
	return &x
}

// reindexAs writes the next index version signed by the index key with the release changed by edit, past Encode,
// which would refuse half notes: a format 1 index, or a format 2 one whose release has no notes-size.
func (n *notesRelease) reindexAs(edit func(x *index.Index)) {
	n.t.Helper()
	n.reindex()
	x := n.readIndex()
	edit(x)
	data, err := json.MarshalIndent(x, "", "  ")
	if err != nil {
		n.t.Fatal(err)
	}
	data = append(data, '\n')
	raw, err := os.ReadFile(n.idxSec)
	if err != nil {
		n.t.Fatal(err)
	}
	key, err := sign.ParseSecretKey(string(raw))
	if err != nil {
		n.t.Fatal(err)
	}
	sig, err := index.Sign(data, x, key)
	if err != nil {
		n.t.Fatal(err)
	}
	os.WriteFile(filepath.Join(n.dir, "index.json"), data, 0o644)
	os.WriteFile(filepath.Join(n.dir, "index.json.minisig"), []byte(sig), 0o644)
}

// checkAgain runs a check and returns what the box then offers and what the mirror (WAN1's, where the route
// goes) was asked. It waits for a check that ended after this one began.
func (l *updLab) checkAgain() (avail, mlog string) {
	l.t.Helper()
	prev := fmt.Sprint(l.status()["last-check"])
	os.WriteFile(l.logs[1], nil, 0o644)
	time.Sleep(1100 * time.Millisecond) // last-check has a one second resolution
	code, out := l.b.runAction("/rest/system/update/action/check", obj{})
	if code != 200 {
		l.t.Fatalf("check: HTTP %d %v", code, out)
	}
	eventually(l.t, 90*time.Second, "a new check ends", func() bool {
		st := l.status()
		now := fmt.Sprint(st["last-check"])
		return l.state() != "checking" && now != prev && now != "" && now != "<nil>"
	})
	st := l.status()
	if !strings.Contains(mirrorLog(l.logs[1]), "GET index.json") {
		l.t.Fatalf("the check ended without asking the mirror for the index: result=%v\n%s", st["result"], mirrorLog(l.logs[1]))
	}
	return fmt.Sprint(st["available"]), mirrorLog(l.logs[1])
}

func TestUpdateReleaseNotesThroughMirror(t *testing.T) {
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			var n *notesRelease
			l := newUpdLabBuilt(t, 1, true, true, true, func(dir string) string {
				var pub string
				n, pub = buildNotesRelease(t, dir)
				return pub
			})
			l.set(obj{"source": []string{updURL(f)}, "channel": "testing"})
			client := f.pick(l.w1.addr4, l.w1.addr6)
			served := func(mlog string) bool { return strings.Contains(mlog, client+" GET "+n.notes+" 200") }
			asked := func(mlog string) bool { return strings.Contains(mlog, "GET "+n.notes) }

			// What the tooling published, read from the file and not from the box: format 2, the notes' size
			// and hash as the bytes themselves give them.
			x := n.readIndex()
			sum := sha256.Sum256([]byte(notesGood))
			if x.Format != 2 || len(x.Releases) != 1 || x.Releases[0].Notes != n.notes ||
				x.Releases[0].NotesSize != int64(len(notesGood)) || x.Releases[0].NotesSHA256 != hex.EncodeToString(sum[:]) {
				t.Fatalf("the index fw-release wrote does not describe the notes (format %d, %d bytes, sha256 %x): %+v", x.Format, len(notesGood), sum, x.Releases)
			}

			good := func(what string) {
				t.Helper()
				avail, mlog := l.checkAgain()
				if !strings.Contains(avail, updVersion) {
					t.Fatalf("%s: the release is not offered: %s", what, avail)
				}
				for _, line := range strings.Split(strings.TrimRight(notesGood, "\n"), "\n") {
					if line != "" && !strings.Contains(avail, "\n  "+line) {
						t.Errorf("%s: the offer does not show the notes line %q:\n%s", what, line, avail)
					}
				}
				if !strings.Contains(avail, "release notes:") || strings.Contains(avail, "couldn't be fetched") {
					t.Errorf("%s: the offer does not carry the notes cleanly:\n%s", what, avail)
				}
				if !served(mlog) {
					t.Errorf("%s: the mirror did not serve the notes to %s:\n%s", what, client, mlog)
				}
				if got := mirrorLog(l.logs[2]); strings.Contains(got, n.notes) {
					t.Errorf("%s: the notes were asked of the dearer WAN's mirror:\n%s", what, got)
				}
			}
			refused := func(what string, injected string, reason ...string) {
				t.Helper()
				avail, mlog := l.checkAgain()
				if !strings.Contains(avail, updVersion) {
					t.Fatalf("%s: a bad notes file took the release's offer with it: %s", what, avail)
				}
				if strings.Contains(avail, "NOTES-MARKER") || strings.Contains(avail, injected) {
					t.Errorf("%s: refused notes were shown:\n%s", what, avail)
				}
				for _, r := range reason {
					if !strings.Contains(avail, r) {
						t.Errorf("%s: the offer does not say %q:\n%s", what, r, avail)
					}
				}
				if !asked(mlog) {
					t.Errorf("%s: control: the box never asked for the notes, so the refusal was not of the file:\n%s", what, mlog)
				}
			}

			good("good")

			// Bigger than notes-size: the size the signed index states bounds the download.
			n.reindex()
			n.setNotes([]byte(notesGood + "INJECTED-BEYOND-THE-SIZE\n"))
			refused("over notes-size", "INJECTED-BEYOND-THE-SIZE", "release notes: the release notes couldn't be fetched", " over the "+strconv.Itoa(len(notesGood))+" ")
			n.reindex()
			good("good after the oversize notes")

			// The size the index states, other bytes: the hash is what catches it.
			n.reindex()
			other := []byte(strings.Replace(notesGood, "NOTES-MARKER-GOOD", "NOTES-MARKER-BAD!", 1))
			if len(other) != len(notesGood) || bytes.Equal(other, []byte(notesGood)) {
				t.Fatal("the test's changed notes must differ and keep the size")
			}
			n.setNotes(other)
			refused("hash differs", "NOTES-MARKER-BAD!", "release notes: the release notes don't match the index's SHA-256")
			n.reindex()
			good("good after the changed notes")

			// A format 1 index has no size: no notes offered and none fetched, though the file is there.
			n.reindexAs(func(x *index.Index) { x.Format = 1 })
			avail, mlog := l.checkAgain()
			if !strings.Contains(avail, updVersion) || strings.Contains(avail, "release notes") || strings.Contains(avail, "NOTES-MARKER") {
				t.Errorf("a format 1 index offered notes or lost the offer:\n%s", avail)
			}
			if asked(mlog) {
				t.Errorf("a format 1 index: the box asked the mirror for notes it has no size for:\n%s", mlog)
			}
			// A format 2 index whose release has no notes-size is the same.
			n.reindexAs(func(x *index.Index) { x.Releases[0].NotesSize = 0 })
			avail, mlog = l.checkAgain()
			if !strings.Contains(avail, updVersion) || strings.Contains(avail, "release notes") || strings.Contains(avail, "NOTES-MARKER") {
				t.Errorf("an index without notes-size offered notes or lost the offer:\n%s", avail)
			}
			if asked(mlog) {
				t.Errorf("an index without notes-size: the box asked the mirror for notes it has no size for:\n%s", mlog)
			}
			// Control for both: the same notes file, the index back to the tool's, and they show.
			n.reindex()
			good("good after the indexes without a size")
		})
	}
	updSomethingRan(t)
}
