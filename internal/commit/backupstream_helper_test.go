package commit_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// makeWith makes a backup in memory with these volumes, their streams sent as a box sends them.
func makeWith(e *commit.Engine, a commit.Actor, pass string, secrets bool, vols []backup.DatasetImage) ([]byte, backup.Header, error) {
	meta := make([]backup.DatasetImage, len(vols))
	for i, v := range vols {
		v.Stream = nil
		meta[i] = v
	}
	var send func(int, io.Writer) error
	if len(vols) > 0 {
		send = func(i int, w io.Writer) error { _, err := w.Write(vols[i].Stream); return err }
	}
	var buf bytes.Buffer
	h, err := e.MakeBackupTo(a, &buf, pass, secrets, meta, send)
	if err != nil {
		return nil, h, err
	}
	return buf.Bytes(), h, nil
}

// readStreams reads every volume's stream into the list, and the file to its end, as a restore does
// before it uses any of them; nil if the file is not whole.
func readStreams(imgs []backup.DatasetImage, src backup.VolumeSource) []backup.DatasetImage {
	out := append([]backup.DatasetImage(nil), imgs...)
	for {
		i, r, err := src.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil
		}
		if out[i].Stream, err = io.ReadAll(r); err != nil {
			return nil
		}
	}
	if src.Finish() != nil {
		return nil
	}
	return out
}

// A-2711. A streamed file that was cut short, or had a volume's frame changed, stages nothing on
// restore-preview and restores no user state, though its config frames are whole: the file is read to
// its end and checked before any of it is used, and the refusal is on the audit record. The control
// is the same file whole.
func TestADamagedStreamedFileIsRefusedWhole(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	vols := []backup.DatasetImage{{Mount: "m1", MountName: "data", Container: "c1", ContainerName: "web", Snapshot: "zroot/x@s", Stream: bytes.Repeat([]byte("v"), 3<<20)}}
	data, h, err := makeWith(a.Engine, root, bakPass, false, vols)
	if err != nil || h.Version != backup.StreamVersion {
		t.Fatalf("%+v %v", h, err)
	}
	changed := bytes.Clone(data)
	changed[len(changed)-200] ^= 1 // inside the last volume frame or the end
	for name, bad := range map[string][]byte{"cut": data[:len(data)-(1<<20)], "changed": changed} {
		cand := a.Candidate(root)
		if _, err := a.Engine.RestoreBackup(root, cand, bytes.NewReader(bad), bakPass, false); err == nil {
			t.Errorf("%s: restore-preview staged a damaged file", name)
		}
		if _, err := a.Engine.RestorePersonal(root, bytes.NewReader(bad), bakPass); err == nil {
			t.Errorf("%s: restore-personal used a damaged file", name)
		}
	}
	n := 0
	for _, e := range a.Audit() {
		if e.Event == "backup.restore" && e.Result == "denied" {
			n++
		}
	}
	if n < 2 {
		t.Errorf("the refusals are not on the audit record: %d", n)
	}
	cand := a.Candidate(root)
	res, err := a.Engine.RestoreBackup(root, cand, bytes.NewReader(data), bakPass, false)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if l, _ := res["datasets"].([]string); len(l) != 1 || !strings.Contains(l[0], fmt.Sprint(3<<20)+" bytes") {
		t.Errorf("control: the volume's size from the file's end: %v", res["datasets"])
	}
}
