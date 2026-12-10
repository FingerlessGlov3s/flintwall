package commit_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func engineAlarm(e *commit.Engine, kind string) (commit.Alarm, bool) {
	for _, a := range e.Alarms() {
		if a.Kind == kind {
			return a, true
		}
	}
	return commit.Alarm{}, false
}

// One list of permissions: the engine's administrator set is made from auth's, so a permission added
// to one is in the other (A-1490).
func TestAdministratorHoldsEveryAuthPermission(t *testing.T) {
	all := commit.AllPerms()
	for _, p := range auth.AllPerms {
		if !all[commit.Perm(p)] {
			t.Errorf("the administrator lacks %s", p)
		}
		if auth.PermHelp[p] == "" {
			t.Errorf("%s has no help", p)
		}
	}
	if len(all) != len(auth.AllPerms)+2 {
		t.Errorf("%d administrator permissions, want auth's %d plus read and write", len(all), len(auth.AllPerms))
	}
}

// ADDON-PERM-1: a full user who isn't root holds the addon permission; a read user doesn't.
func TestFullUserHoldsAddonAndReadDoesNot(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	fid := addUser(t, b, root, "alice", "full", "", "192.0.2.0/24")
	rid := addUser(t, b, root, "bob", "read", "", "192.0.2.0/24")
	alice := b.Engine.ActorFor("alice", uidOf(t, b, fid))
	bob := b.Engine.ActorFor("bob", uidOf(t, b, rid))
	if !alice.Can(commit.PermAddon) {
		t.Error("a full user is refused addon actions")
	}
	if bob.Can(commit.PermAddon) {
		t.Error("a read user holds the addon permission")
	}
}

// F-2: a walk that cannot read the logs says so. Control: with reads working there is no such alarm,
// and once they work again it clears.
func TestFailedIntegrityWalkIsAlarmed(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	if _, err := b.Engine.CheckIntegrity(); err != nil {
		t.Fatal(err)
	}
	if _, ok := engineAlarm(b.Engine, "integrity-unchecked"); ok {
		t.Fatal("control: the alarm stands with the logs readable")
	}
	restore := commit.FailAuditReadForTest(b.Engine, errors.New("input/output error"))
	if _, err := b.Engine.CheckIntegrity(); err == nil {
		t.Fatal("the walk did not fail")
	}
	al, ok := engineAlarm(b.Engine, "integrity-unchecked")
	if !ok || !strings.Contains(al.Detail, "input/output error") {
		t.Fatalf("no alarm for a walk that failed: %+v", b.Engine.Alarms())
	}
	restore()
	if _, err := b.Engine.CheckIntegrity(); err != nil {
		t.Fatal(err)
	}
	if _, ok := engineAlarm(b.Engine, "integrity-unchecked"); ok {
		t.Error("the alarm stands after the walk works again")
	}
}

// F-3 through the engine: the alarm names the unreadable reference and what uses it.
func TestSecretsAlarmNamesTheUnreadableAndItsReferrer(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	id := addUser(t, b, root, "alice", "full", newPassword(t), "192.0.2.0/24")
	addUser(t, b, root, "bob", "full", newPassword(t), "192.0.2.0/24")
	commit.CheckSecretKeyForTest(b.Engine)
	if _, ok := engineAlarm(b.Engine, "secrets"); ok {
		t.Fatal("control: the alarm stands with every secret readable")
	}
	ref := rowSecretRef(t, b, system.UserPath, id, "password")
	file := filepath.Join(b.Dir, "secrets", strings.TrimPrefix(ref, schema.SecretRefPrefix)+".json")
	if err := os.WriteFile(file, []byte(`{"id":"x","nonce":"AAAA","ciphertext":"AAAA"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	commit.CheckSecretKeyForTest(b.Engine)
	al, ok := engineAlarm(b.Engine, "secrets")
	if !ok || !strings.Contains(al.Detail, ref) || !strings.Contains(al.Detail, system.UserPath+" "+id+" password") {
		t.Fatalf("the alarm doesn't name the damaged secret and its referrer: %+v", al)
	}
	if strings.Contains(al.Detail, "bob") {
		t.Errorf("the alarm names a user whose secret is fine: %s", al.Detail)
	}
}

// F-5: a process of an image account that has a Flintwall user's name is not that user, and nor is a
// local account that is neither root nor a user (A-1547). Controls: the user's own uid, and root.
func TestPeerIsMatchedByUIDAndStrangersAreRefused(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	id := addUser(t, b, root, "alice", "full", "", "192.0.2.0/24")
	real := uidOf(t, b, id)

	if a := b.Engine.ActorFor("alice", real); a.Refused != "" || !a.CanWrite(fake.Link.Path) {
		t.Fatalf("control: the user's own account is refused or can't write: %+v", a)
	}
	imposter := b.Engine.ActorFor("alice", real+1)
	if imposter.Refused == "" || imposter.Can(commit.PermRead) || imposter.CanRead(fake.Link.Path) {
		t.Errorf("another uid with the user's name got access: %+v", imposter)
	}
	stranger := b.Engine.ActorFor("nobody", 65534)
	if stranger.Refused == "" || stranger.CanRead(fake.Link.Path) {
		t.Errorf("a local account that is no user can read: %+v", stranger)
	}
	if r := b.Engine.ActorFor("root", 0); r.Refused != "" || !r.CanWrite(system.UserPath) {
		t.Errorf("control: root is refused or limited: %+v", r)
	}
	// Audited, and not more than once a minute per account.
	b.Engine.AuditPeerRefused(stranger)
	b.Engine.AuditPeerRefused(stranger)
	n := 0
	for _, e := range b.Audit() {
		if e.Event == "auth.refused" && e.Result == "denied" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d auth.refused entries for two refusals in a minute, want 1", n)
	}
	b.Clock.Advance(2 * 60 * 1e9)
	b.Engine.AuditPeerRefused(stranger)
	n = 0
	for _, e := range b.Audit() {
		if e.Event == "auth.refused" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d entries after a minute has passed, want 2", n)
	}
}

// MASTERKEY-GIVEUP-1: after the master key is started over and the old secret files are moved aside
// (flintwalld --init-master-key, A-1743), a config that still names them is said to: the alarm names the
// row and field to enter again, never an empty value, and it ends when the value is entered. Control: with
// every secret in the store there is no alarm.
func TestSecretsAlarmNamesWhatWasGivenUp(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	id := addUser(t, b, root, "alice", "full", newPassword(t), "192.0.2.0/24")
	addUser(t, b, root, "bob", "full", newPassword(t), "192.0.2.0/24")
	commit.CheckSecretKeyForTest(b.Engine)
	if _, ok := engineAlarm(b.Engine, "secrets"); ok {
		t.Fatal("control: the alarm stands with every secret in the store")
	}
	ref := rowSecretRef(t, b, system.UserPath, id, "password")
	file := filepath.Join(b.Dir, "secrets", strings.TrimPrefix(ref, schema.SecretRefPrefix)+".json")
	given := filepath.Join(b.Dir, "given-up")
	if err := os.MkdirAll(given, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file, filepath.Join(given, filepath.Base(file))); err != nil {
		t.Fatal(err)
	}
	b.Restart()
	al, ok := engineAlarm(b.Engine, "secrets")
	if !ok || !strings.Contains(al.Detail, system.UserPath+" "+id+" password") || !strings.Contains(al.Detail, "entered again") {
		t.Fatalf("the alarm doesn't name the secret that was given up: %+v", al)
	}
	if strings.Contains(al.Detail, "bob") {
		t.Errorf("the alarm names a user whose secret is in the store: %s", al.Detail)
	}
}
