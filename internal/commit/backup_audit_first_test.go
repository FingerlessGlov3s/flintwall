package commit_test

import (
	"bytes"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
)

// A backup that holds every secret, and a restore that replaces container volumes, are put
// on the audit record before they happen, and with the record unwritable they don't happen: before,
// they ran and left only an alarm. The controls are the same acts with the log working, which run
// and are recorded. A backup's secrets were already behind the export's entry, which is written
// before the file is made, so those two assertions held before and are the controls for the restore.
func TestSecretBackupAndVolumeRestoreAreAuditedFirst(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	vols := []backup.DatasetImage{{Mount: "m1", MountName: "data", Container: "c1", ContainerName: "web", Snapshot: "zroot/x@s", Stream: []byte("volume-bytes")}}
	data, _, err := makeWith(a.Engine, root, bakPass, true, vols)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if !a.HasAudit("backup.make") || !a.HasAudit("config.export") {
		t.Error("control: the backup was not audited")
	}
	applied := 0
	apply := func(imgs []backup.DatasetImage, src backup.VolumeSource) (map[string]any, error) {
		applied++
		return map[string]any{}, nil
	}
	if _, err := a.Engine.RestoreDatasets(root, bytes.NewReader(data), bakPass, apply); err != nil || applied != 1 {
		t.Fatalf("control: %v, applied %d", err, applied)
	}

	restore := commit.FailAuditForTest(a.Engine, errors.New("no space left on device"))
	defer restore()
	if out, _, err := a.Engine.MakeBackup(root, bakPass, true); err == nil || out != nil {
		t.Errorf("a backup with every secret was made with the audit log unwritable: %v", err)
	}
	if out, _, err := makeWith(a.Engine, root, bakPass, false, vols); err == nil || out != nil {
		t.Errorf("a backup with container volumes was made with the audit log unwritable: %v", err)
	}
	if _, err := a.Engine.RestoreDatasets(root, bytes.NewReader(data), bakPass, apply); err == nil || applied != 1 {
		t.Errorf("volumes were replaced with the audit log unwritable: %v, applied %d", err, applied)
	}
}

// A wrong passphrase on restore-personal leaves a denied entry, as the two other restores
// do; the control is the entry for a right one, and the written state is untouched by the wrong one.
func TestRestorePersonalWithAWrongPassphraseIsAudited(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	root := testbox.Admin("root")
	data, _, err := a.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	other := newTOTPBox(t)
	if _, err := other.Engine.RestorePersonal(root, bytes.NewReader(data), "another passphrase!"); err == nil {
		t.Fatal("a wrong passphrase restored")
	}
	denied := false
	for _, e := range other.Audit() {
		if e.Event == "backup.restore-personal" && e.Result == "denied" {
			denied = true
		}
	}
	if !denied {
		t.Error("a wrong passphrase on restore-personal left no denied entry")
	}
	if other.Engine.TOTPEnrolled("alice") {
		t.Error("the wrong passphrase restored an enrolment")
	}
	if _, err := other.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass); err != nil || !other.Engine.TOTPEnrolled("alice") {
		t.Errorf("control: %v", err)
	}
	// With the log unwritable nothing is written.
	third := newTOTPBox(t)
	restore := commit.FailAuditForTest(third.Engine, errors.New("input/output error"))
	_, err = third.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass)
	restore()
	if err == nil || third.Engine.TOTPEnrolled("alice") {
		t.Errorf("restore-personal wrote with the audit log unwritable: %v", err)
	}
}
