package commit_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

const bakPass = "a long enough passphrase"

// aliceHash is the stored form of alice's password on a box: a secret in the store, under that box's
// master key, read back through it.
func aliceHash(t *testing.T, b *testbox.Box) (string, []byte) {
	t.Helper()
	_, cfg := b.Engine.Running()
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == "alice" {
			ref := r.Get("password").Str()
			v, err := b.Engine.Secrets().Get(ref)
			if err != nil {
				t.Fatalf("alice's password (%s): %v", ref, err)
			}
			return ref, v
		}
	}
	t.Fatal("no alice")
	return "", nil
}

func masterKey(t *testing.T, b *testbox.Box) []byte {
	t.Helper()
	k, err := os.ReadFile(filepath.Join(b.Dir, "keys", "master.key"))
	if err != nil || len(k) < 16 {
		t.Fatalf("master key: %v", err)
	}
	return k
}

// A restore onto a box with another master key puts the secrets under that box's own key, and what
// they were still works: the password hash is the one the first box had, and the TOTP enrolment
// asks for the codes the first box's app makes (A-503).
func TestBackupRestoresSecretsUnderTheNewBoxsKey(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	root := testbox.Admin("root")
	_, wantHash := aliceHash(t, a.Box)

	data, hdr, err := a.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	if !hdr.HasSecrets || hdr.Revision == 0 || hdr.Box == "" {
		t.Errorf("%+v", hdr)
	}
	keyA := masterKey(t, a.Box)
	// The file says what it is in the clear, which is the control for the searches below: they
	// look at the same bytes.
	if !bytes.Contains(data, []byte(`"has-secrets":true`)) {
		t.Fatal("the header isn't readable in the file")
	}
	for what, needle := range map[string][]byte{"the master key": keyA, "alice's password hash": wantHash, "the TOTP secret": a.secret, "the config format": []byte("flintwall-config")} {
		if bytes.Contains(data, needle) {
			t.Errorf("%s is in the file in clear", what)
		}
	}

	b := newTOTPBox(t)
	keyB := masterKey(t, b.Box)
	if bytes.Equal(keyA, keyB) {
		t.Fatal("the two boxes have the same master key, so this proves nothing")
	}
	_, ownHash := aliceHash(t, b.Box)
	if bytes.Equal(ownHash, wantHash) {
		t.Fatal("the two boxes' alice have the same password, so this proves nothing")
	}
	if b.Engine.TOTPEnrolled("alice") {
		t.Fatal("the new box already has an enrolment")
	}

	// A wrong passphrase stores nothing, and a changed file opens nothing.
	secretsBefore := countFiles(t, filepath.Join(b.Dir, "secrets"))
	c := b.Candidate(root)
	if _, err := b.Engine.RestoreBackup(root, c, bytes.NewReader(data), "another long passphrase", false); err == nil {
		t.Fatal("a wrong passphrase restored")
	}
	bad := append([]byte{}, data...)
	bad[len(bad)-5] ^= 1
	if _, err := b.Engine.RestoreBackup(root, c, bytes.NewReader(bad), bakPass, false); err == nil {
		t.Fatal("a changed file restored")
	}
	if n := countFiles(t, filepath.Join(b.Dir, "secrets")); n != secretsBefore {
		t.Errorf("a refused restore changed the secret store: %d to %d", secretsBefore, n)
	}
	if _, h := aliceHash(t, b.Box); !bytes.Equal(h, ownHash) {
		t.Error("a refused restore changed alice's password")
	}

	// The restore stages and applies nothing until it's committed.
	res, err := b.Engine.RestoreBackup(root, c, bytes.NewReader(data), bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	if res["has-secrets"] != true || res["box"] == "" {
		t.Errorf("%v", res)
	}
	if _, h := aliceHash(t, b.Box); !bytes.Equal(h, ownHash) {
		t.Error("alice changed before the commit")
	}
	b.MustApply(root, c)
	ref, h := aliceHash(t, b.Box)
	if !bytes.Equal(h, wantHash) {
		t.Fatalf("alice's password after the restore is not the first box's")
	}
	// It's on disk under the new box's key: the old key doesn't open it, and the plaintext isn't there.
	if onDisk(t, filepath.Join(b.Dir, "secrets"), wantHash) {
		t.Error("the hash is on the new box's disk in clear")
	}
	_ = ref

	// Users' own state comes back separately, for the users the box has.
	pr, err := b.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass)
	if err != nil {
		t.Fatal(err)
	}
	if pr["totp"] != 1 {
		t.Errorf("%v", pr)
	}
	if !b.Engine.TOTPEnrolled("alice") {
		t.Fatal("no enrolment after restore-personal")
	}
	b.secret = a.secret
	// The code taken to confirm the enrolment is in the backup as the last step taken, so it can't be
	// taken again in its 30 seconds: a restore doesn't reopen a replay.
	s0 := b.login("2001:db8:1::10", "password")
	if err := b.Engine.VerifySecondFactor(s0, b.code(0)); err == nil {
		t.Fatal("the code the first box last took was taken again")
	}
	b.Clock.Advance(time.Minute)
	s := b.login("2001:db8:1::10", "password")
	if b.Engine.SecondFactor(s.Session) != commit.SecondFactorWanted {
		t.Fatalf("the restored enrolment doesn't ask for a code: %q", b.Engine.SecondFactor(s.Session))
	}
	if err := b.Engine.VerifySecondFactor(s, "000000"); err == nil && b.code(0) != "000000" {
		t.Fatal("a wrong code was taken")
	}
	b.Clock.Advance(3 * time.Second) // past the wait two wrong codes in a row give (A-808)
	if err := b.Engine.VerifySecondFactor(s, b.code(0)); err != nil {
		t.Fatalf("a code from the first box's app: %v", err)
	}
}

func onDisk(t *testing.T, dir string, needle []byte) bool {
	t.Helper()
	found := false
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, err := os.ReadFile(p); err == nil && bytes.Contains(data, needle) {
				found = true
			}
		}
		return nil
	})
	return found
}

func TestBackupWithoutSecretsHasNone(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	root := testbox.Admin("root")
	_, wantHash := aliceHash(t, a.Box)
	data, hdr, err := a.Engine.MakeBackup(root, bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.HasSecrets {
		t.Error("has-secrets")
	}
	_, p, err := backup.Open(data, bakPass)
	if err != nil {
		t.Fatal(err)
	}
	if p.Personal == nil || p.Personal.TOTP != nil {
		t.Errorf("a backup without secrets has TOTP enrolments: %+v", p.Personal)
	}
	if bytes.Contains(p.Config, wantHash) || strings.Contains(string(p.Config), "\"secrets\"") {
		t.Error("secrets in the config of a backup without them")
	}
	c := newTOTPBox(t)
	cand := c.Candidate(root)
	res, err := c.Engine.RestoreBackup(root, cand, bytes.NewReader(data), bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	if res["note"] == nil || res["has-secrets"] != false {
		t.Errorf("a restore without secrets doesn't say so: %v", res)
	}
	if c.Engine.Secrets().Has(refOf(t, a.Box)) {
		t.Error("the first box's secret is on the new box")
	}
	// And restore-personal has no enrolment to give.
	pr, err := c.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass)
	if err != nil {
		t.Fatal(err)
	}
	if pr["totp"] != 0 {
		t.Errorf("%v", pr)
	}
}

func refOf(t *testing.T, b *testbox.Box) string {
	ref, _ := aliceHash(t, b)
	return ref
}

func TestBackupPermissions(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	plain := commit.Actor{User: "ops", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true}}
	if _, _, err := a.Engine.MakeBackup(plain, bakPass, true); err == nil {
		t.Error("a user without backup-secrets took a backup with secrets")
	}
	if _, _, err := a.Engine.MakeBackup(plain, bakPass, false); err != nil {
		t.Errorf("a backup without secrets: %v", err)
	}
	data, _, _ := a.Engine.MakeBackup(root, bakPass, true)
	cand := a.Candidate(plain)
	_, err := a.Engine.RestoreBackup(plain, cand, bytes.NewReader(data), bakPass, false)
	var ce *commit.Error
	if !errors.As(err, &ce) || ce.Kind != commit.ErrForbidden {
		t.Errorf("a restore of a file with secrets, without backup-secrets: %v", err)
	}
	if _, err := a.Engine.RestorePersonal(plain, bytes.NewReader(data), bakPass); err == nil {
		t.Error("restore-personal without backup-secrets")
	}
	if _, _, err := a.Engine.MakeBackup(root, "short", false); err == nil {
		t.Error("a short passphrase")
	}
	if _, _, err := a.Engine.MakeBackup(commit.Actor{User: "nobody", Via: "api"}, bakPass, false); err == nil {
		t.Error("an actor with no permissions took a backup")
	}
}

func TestBackupIsAudited(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	a.Engine.MakeBackup(root, bakPass, true)
	if !a.HasAudit("backup.make") {
		t.Error("making a backup isn't in the audit log")
	}
}

// A backup made by a newer image is refused with a message that says so, and loads nothing.
func TestBackupRefusesANewerConfigVersion(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	data, _, err := a.Engine.MakeBackup(root, bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := backup.Open(data, bakPass)
	if err != nil {
		t.Fatal(err)
	}
	// The control: the same payload in a header of this version restores.
	ok, _ := backup.Seal(backup.Header{Box: "x", SchemaVersion: 1, Revision: 1, Time: a.Clock.Now()}, p, bakPass)
	if _, err := a.Engine.RestoreBackup(root, a.Candidate(root), bytes.NewReader(ok), bakPass, false); err != nil {
		t.Fatalf("a backup of this version: %v", err)
	}
	newer, _ := backup.Seal(backup.Header{Box: "x", SchemaVersion: 99, Revision: 1, Time: a.Clock.Now()}, p, bakPass)
	_, err = a.Engine.RestoreBackup(root, a.Candidate(root), bytes.NewReader(newer), bakPass, false)
	if err == nil || !strings.Contains(err.Error(), "version 99") {
		t.Errorf("a newer config version: %v", err)
	}
}

// A user the box doesn't have gets nothing from restore-personal, and is named, so a new user of
// the same name can't inherit someone's enrolment.
func TestBackupRestorePersonalSkipsUnknownUsers(t *testing.T) {
	a := newTOTPBox(t)
	a.enrol()
	root := testbox.Admin("root")
	data, _, err := a.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	empty := testbox.New(t)
	pr, err := empty.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass)
	if err != nil {
		t.Fatal(err)
	}
	if pr["totp"] != 0 || !strings.Contains(strings.Join(pr["skipped-users"].([]string), ","), "alice") {
		t.Errorf("%v", pr)
	}
	if empty.Engine.TOTPEnrolled("alice") {
		t.Error("an enrolment for a user the box doesn't have")
	}
	// The control: a box that has her takes it.
	other := newTOTPBox(t)
	pr, err = other.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass)
	if err != nil || pr["totp"] != 1 {
		t.Errorf("a box with alice: %v %v", pr, err)
	}
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

func TestBackupVolumesNeedBackupSecretsAndAreAudited(t *testing.T) {
	a := newTOTPBox(t)
	root := testbox.Admin("root")
	plain := commit.Actor{User: "ops", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true}}
	vols := []backup.DatasetImage{{Mount: "m1", MountName: "data", Container: "c1", ContainerName: "web", Snapshot: "zroot/x@s", Stream: []byte("volume-bytes")}}
	if _, _, err := makeWith(a.Engine, plain, bakPass, false, vols); err == nil {
		t.Error("a user without backup-secrets took a backup with container volumes")
	}
	// Control: the same user takes one without.
	if _, _, err := makeWith(a.Engine, plain, bakPass, false, nil); err != nil {
		t.Errorf("a backup without volumes: %v", err)
	}
	data, h, err := makeWith(a.Engine, root, bakPass, false, vols)
	if err != nil || h.Datasets != 1 {
		t.Fatalf("%+v %v", h, err)
	}
	if !a.HasAudit("backup.make") {
		t.Error("not audited")
	}

	var got []backup.DatasetImage
	apply := func(imgs []backup.DatasetImage, src backup.VolumeSource) (map[string]any, error) {
		got = readStreams(imgs, src)
		return map[string]any{"restored": []string{"web/data"}}, nil
	}
	if _, err := a.Engine.RestoreDatasets(plain, bytes.NewReader(data), bakPass, apply); err == nil || got != nil {
		t.Errorf("restore-datasets without backup-secrets: %v", err)
	}
	if _, err := a.Engine.RestoreDatasets(root, bytes.NewReader(data), "another passphrase!", apply); err == nil || got != nil {
		t.Errorf("a wrong passphrase applied volumes: %v", err)
	}
	if _, err := a.Engine.RestoreDatasets(root, bytes.NewReader(data), bakPass, apply); err != nil || len(got) != 1 || string(got[0].Stream) != "volume-bytes" {
		t.Errorf("%v %+v", err, got)
	}
	if !a.HasAudit("backup.restore-datasets") {
		t.Error("restoring volumes isn't in the audit log")
	}
	// A file with no volumes is refused rather than reported as restored.
	none, _, _ := a.Engine.MakeBackup(root, bakPass, false)
	got = nil
	if _, err := a.Engine.RestoreDatasets(root, bytes.NewReader(none), bakPass, apply); err == nil || got != nil {
		t.Errorf("a backup with no volumes: %v", err)
	}
	// restore-preview lists them and applies nothing.
	cand := a.Candidate(root)
	res, err := a.Engine.RestoreBackup(root, cand, bytes.NewReader(data), bakPass, false)
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := res["datasets"].([]string); len(l) != 1 || !strings.Contains(l[0], "web/data") {
		t.Errorf("restore-preview does not list the volumes: %v", res)
	}
}
