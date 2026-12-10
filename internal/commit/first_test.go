package commit_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

const goodFirst = `{"format":"flintwall-first-config","rows":[
	{"path":"/system/identity","fields":{"name":"fresh-box"}},
	{"path":"/test/link","fields":{"name":"mgmt0","mtu":1400}}
]}`

// freshBox is a box that has never committed anything, about to be told its first config.
func freshBox(t *testing.T) *testbox.Box {
	t.Helper()
	b := testbox.New(t)
	if rev, _ := b.Engine.Running(); rev != 0 {
		t.Fatalf("a new box is at revision %d", rev)
	}
	return b
}

func from(s string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(s), nil } }

func TestFirstConfigIsARevisionBootThenApplies(t *testing.T) {
	b := freshBox(t)
	if _, ok := b.Kernel.Object("link/mgmt0"); ok {
		t.Fatal("control: the link is already in the kernel")
	}
	rev, err := b.Engine.FirstConfig(context.Background(), from(goodFirst))
	if err != nil {
		t.Fatal(err)
	}
	if rev != 1 {
		t.Fatalf("revision %d", rev)
	}
	// Writing it changes nothing in the kernel. That's Boot's job, on the same path as every boot.
	if _, ok := b.Kernel.Object("link/mgmt0"); ok {
		t.Error("the first config reached the kernel before Boot")
	}
	if b.Hostname.Name == "fresh-box" {
		t.Error("the first config set the name before Boot")
	}
	res, err := b.Engine.Boot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Running != 1 {
		t.Errorf("booted to revision %d", res.Running)
	}
	if got := mtuOf(t, b, "mgmt0"); got != "1400" {
		t.Errorf("mtu %s", got)
	}
	if b.Hostname.Name != "fresh-box" {
		t.Errorf("hostname %q", b.Hostname.Name)
	}
	hist := readRecord(t, b, 1)
	if hist.Source != store.SourceFirstConfig || hist.Author != "system" {
		t.Errorf("recorded as %q by %q", hist.Source, hist.Author)
	}
	if !b.HasAudit("commit.applied") || !b.HasAudit("commit.record") {
		t.Error("it isn't in the audit log")
	}
	if got := b.Engine.Candidates(commit.Actor{User: "system"}); len(got) != 0 {
		t.Errorf("a candidate was left behind: %+v", got)
	}
	if res, err := b.Engine.CheckIntegrity(); err != nil || !res.OK() {
		t.Errorf("the log doesn't verify: %+v, %v", res, err)
	}
}

func readRecord(t *testing.T, b *testbox.Box, rev int) *store.Record {
	t.Helper()
	l, err := store.OpenLog(filepath.Join(b.Dir, "config", "commits"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := l.Record(rev)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// Once any revision is applied, the file is never even read. Each of these would change the box.
func TestFirstConfigNeverRewritesALaterConfig(t *testing.T) {
	b := freshBox(t)
	if _, err := b.Engine.FirstConfig(context.Background(), from(goodFirst)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "mgmt0", F{"mtu": num(1300)})
	b.MustApply(a, c)
	head := b.Engine.StatusNow().Head

	read := 0
	for name, f := range map[string]func() ([]byte, error){
		"the same file": func() ([]byte, error) { read++; return []byte(goodFirst), nil },
		"another file":  func() ([]byte, error) { read++; return []byte(strings.ReplaceAll(goodFirst, "1400", "1200")), nil },
		"a broken file": func() ([]byte, error) { read++; return []byte("{"), nil },
		"no file":       func() ([]byte, error) { read++; return nil, os.ErrNotExist },
	} {
		rev, err := b.Engine.FirstConfig(context.Background(), f)
		if err != nil || rev != 0 {
			t.Errorf("%s: revision %d, %v", name, rev, err)
		}
	}
	if read != 0 {
		t.Errorf("the file was read %d times", read)
	}
	if got := b.Engine.StatusNow().Head; got != head {
		t.Errorf("head moved from %d to %d", head, got)
	}
	b.Restart()
	if got := mtuOf(t, b, "mgmt0"); got != "1300" {
		t.Errorf("after a restart the mtu is %s", got)
	}
}

// Whatever is wrong with it: an error, nothing recorded, nothing in the kernel, and no candidate kept.
// The caller stops on the error, so the boot's fixed table stays.
func TestFirstConfigRefusesWhatsWrong(t *testing.T) {
	cases := map[string]string{
		"not JSON":       `{`,
		"trailing text":  goodFirst + ` {}`,
		"wrong format":   `{"format":"something-else","rows":[]}`,
		"no format":      `{"rows":[]}`,
		"an unknown key": `{"format":"flintwall-first-config","rows":[],"extra":1}`,
		"a row's key":    `{"format":"flintwall-first-config","rows":[{"path":"/system/identity","fields":{},"oops":1}]}`,
		"unknown object": `{"format":"flintwall-first-config","rows":[{"path":"/no/such","fields":{}}]}`,
		"unknown field":  `{"format":"flintwall-first-config","rows":[{"path":"/system/identity","fields":{"nom":"x"}}]}`,
		"a bad value":    `{"format":"flintwall-first-config","rows":[{"path":"/system/identity","fields":{"name":"not a label!"}}]}`,
		"row is missing": `{"format":"flintwall-first-config","rows":[{"path":"/test/link","fields":{"mtu":1400}}]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			b := freshBox(t)
			rev, err := b.Engine.FirstConfig(context.Background(), from(doc))
			if err == nil {
				t.Fatalf("took it, as revision %d", rev)
			}
			if got := b.Engine.StatusNow().Head; got != 0 {
				t.Errorf("head is %d", got)
			}
			if _, ok := b.Kernel.Object("link/mgmt0"); ok {
				t.Error("it reached the kernel")
			}
			if b.Hostname.Name == "fresh-box" || b.Hostname.Name == "x" {
				t.Errorf("the name reached the kernel: %s", b.Hostname.Name)
			}
			if got := b.Engine.Candidates(commit.Actor{User: "system"}); len(got) != 0 {
				t.Errorf("a candidate was left behind: %+v", got)
			}
		})
	}
	t.Run("no file", func(t *testing.T) {
		b := freshBox(t)
		_, err := b.Engine.FirstConfig(context.Background(), func() ([]byte, error) { return nil, errors.New("no such file") })
		if err == nil || !strings.Contains(err.Error(), "no such file") {
			t.Errorf("%v", err)
		}
	})
	// The control: the same box, once given a good one, goes on as if nothing had happened.
	t.Run("then a good one", func(t *testing.T) {
		b := freshBox(t)
		if _, err := b.Engine.FirstConfig(context.Background(), from(`{`)); err == nil {
			t.Fatal("took a broken file")
		}
		rev, err := b.Engine.FirstConfig(context.Background(), from(goodFirst))
		if err != nil || rev != 1 {
			t.Errorf("revision %d, %v", rev, err)
		}
	})
}

// A power cut between the record and its outcome. Boot would finish that as an ordinary commit, and an
// ordinary commit that fails reverts to revision 0, which is the empty config this exists to avoid.
func TestFirstConfigCrashBeforeItsOutcome(t *testing.T) {
	crash := false
	b := testbox.New(t, func(o *commit.Options) {
		o.Probe = func(p string) {
			if crash && strings.HasSuffix(p, "outcome:before") {
				panic("power cut")
			}
		}
	})
	crash = true
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("control: the crash didn't happen")
			}
		}()
		_, _ = b.Engine.FirstConfig(context.Background(), from(goodFirst))
	}()
	crash = false
	b.Engine.Close()

	// The daemon's next start: open, then this, then Boot.
	opts := b.Options
	opts.Root, opts.Registry, opts.Graph = b.Dir, b.Registry, b.Graph
	opts.KeySource = store.KeyFile{Path: filepath.Join(b.Dir, "keys", "master.key")}
	e, err := commit.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if got := e.StatusNow(); got.InFlight == nil || got.Running != 0 {
		t.Fatalf("control: expected revision 1 in flight, got %+v", got)
	}
	read := 0
	rev, err := e.FirstConfig(context.Background(), func() ([]byte, error) { read++; return []byte(goodFirst), nil })
	if err != nil || rev != 1 {
		t.Fatalf("revision %d, %v", rev, err)
	}
	if read != 0 {
		t.Error("it wrote a second one, rather than finishing the first")
	}
	got := e.StatusNow()
	if got.Running != 1 || got.InFlight != nil || got.Head != 1 {
		t.Errorf("%+v", got)
	}
	// In the crash the candidate stays on disk, and Boot tidies it up, as it does for any commit.
	res, err := e.Boot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Running != 1 {
		t.Errorf("booted to %d", res.Running)
	}
	if got := mtuOf(t, b, "mgmt0"); got != "1400" {
		t.Errorf("mtu %s", got)
	}
}

// The real schema, with the file fw-platform writes. Its own test compares what it writes to this file.
func TestFirstConfigFileMeetsTheRealSchema(t *testing.T) {
	for _, name := range []string{"first-config.json", "first-config-none.json", "first-config-no-ipv6.json", "first-config-slaac.json", "first-config-user.json", "first-config-console-only.json"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "image", "fwplatform", "testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			reg, err := all.Registry()
			if err != nil {
				t.Fatal(err)
			}
			g, err := recon.NewGraph()
			if err != nil {
				t.Fatal(err)
			}
			e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			rev, err := e.FirstConfig(context.Background(), from(string(data)))
			if err != nil {
				t.Fatal(err)
			}
			if rev != 1 {
				t.Errorf("revision %d", rev)
			}
			_, cfg := e.Running()
			if got := len(cfg.Rows("/firewall/zone")); (name != "first-config-none.json" && name != "first-config-console-only.json") != (got == 1) {
				t.Errorf("%d zones", got)
			}
			// The first user and its key, when the installer had one (A-460).
			if users, keys := len(cfg.Rows("/system/user")), len(cfg.Rows("/system/user/ssh-key")); (name == "first-config-user.json" || name == "first-config-console-only.json") != (users == 1 && keys == 1) {
				t.Errorf("%d users, %d keys", users, keys)
			}
			if name != "first-config-user.json" && name != "first-config-console-only.json" {
				return
			}
			// The installer's password is admin's (A-460): the hash goes to the secret store as it is,
			// and checks the password it was made from, and nothing else. The field never holds it.
			users := cfg.Rows("/system/user")
			ref := users[0].Get("password").Str()
			if ref == "" || strings.HasPrefix(ref, "$argon2id$") {
				t.Fatalf("admin's password field: %q", ref)
			}
			stored, err := e.Secrets().Get(ref)
			if err != nil {
				t.Fatal(err)
			}
			if !login.VerifyPassword(stored, []byte("golden-password-for-tests")) {
				t.Error("the installer's password doesn't check against what the first config stored")
			}
			if login.VerifyPassword(stored, []byte("golden-password-for-test")) {
				t.Error("control: a different password checks too")
			}
		})
	}
}

// A password-hash is a first config's only, on a user, and only an argon2id one: anything else
// refuses the whole first config, so a box never boots with a password nobody chose (A-460).
func TestFirstConfigRefusesABadPasswordHash(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "image", "fwplatform", "testdata", "first-config-user.json"))
	if err != nil {
		t.Fatal(err)
	}
	good := "$argon2id$v=19$m=65536,t=3,p=4$Y1AfVLqMg0Y1itFQEeoyGQ$Dl05YG17BHYF7VOGAbhCocs8X7ZGKORIA709Iu9ruZ0"
	if !strings.Contains(string(data), good) {
		t.Fatal("the golden file's hash has changed: update this test")
	}
	for _, bad := range []string{"$6$m1testsalt$abc", "plain-text-password", ""} {
		t.Run(bad, func(t *testing.T) {
			reg, err := all.Registry()
			if err != nil {
				t.Fatal(err)
			}
			g, err := recon.NewGraph()
			if err != nil {
				t.Fatal(err)
			}
			e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			if _, err := e.FirstConfig(context.Background(), from(strings.Replace(string(data), good, bad, 1))); err == nil {
				t.Errorf("a password-hash of %q was taken", bad)
			}
		})
	}
}

// A boot that applies the running revision ends a failsafe state, and so its alarm, as nothing else
// would until the next commit. One that fails leaves it, and raises its own.
func TestABootThatAppliesClearsTheFailsafeAlarm(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	// What's in the kernel has gone, and putting it back fails: the boot's apply can't finish.
	if err := b.Kernel.Do("delete", "link/wan0", nil); err != nil {
		t.Fatal(err)
	}
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/wan0"})
	b.Restart()
	if alarms := b.Engine.Alarms(); len(alarms) == 0 || alarms[0].Kind != "failsafe" {
		t.Fatalf("control: a boot that can't apply raises the alarm: %+v", alarms)
	}
	b.Restart()
	if alarms := b.Engine.Alarms(); len(alarms) == 0 {
		t.Error("the alarm went while the box was still failing")
	}
	b.Kernel.ClearFaults()
	b.Restart()
	if alarms := b.Engine.Alarms(); len(alarms) != 0 {
		t.Errorf("the alarm stayed, on a box that's fine now: %+v", alarms)
	}
}
