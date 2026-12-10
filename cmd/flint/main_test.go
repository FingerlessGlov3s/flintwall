package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// fixture runs a real API on a real socket, and flint against it, as main does.
type fixture struct {
	*testbox.Box
	t    *testing.T
	sock string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	b := testbox.New(t)
	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return testbox.Admin("alice"), nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "ff")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.Serve(ctx, l, srv.Handler()) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return &fixture{Box: b, t: t, sock: sock}
}

// flint runs one command, as one process would, and returns exit code, stdout and stderr.
func (f *fixture) flint(args ...string) (int, string, string) {
	f.t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"--socket", f.sock}, args...), strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func (f *fixture) ok(args ...string) string {
	f.t.Helper()
	code, out, errb := f.flint(args...)
	if code != 0 {
		f.t.Fatalf("flint %v: exit %d: %s", args, code, errb)
	}
	return out
}

func (f *fixture) refused(args ...string) string {
	f.t.Helper()
	code, out, errb := f.flint(args...)
	if code == 0 {
		f.t.Fatalf("flint %v should fail: %s", args, out)
	}
	return errb
}

func (f *fixture) base() {
	f.t.Helper()
	f.ok("add", "/test/link", "name=wan0")
	f.ok("add", "/test/tunnel", "name=tun0", "parent=wan0")
	f.ok("commit", "message=base")
}

// T-SCHEMA-1 on the CLI.
func TestUnknownFieldsAreRefused(t *testing.T) {
	f := newFixture(t)
	f.base()
	msg := f.refused("set", "/test/link", "wan0", "mut=1400")
	if !strings.Contains(msg, "mut") || !strings.Contains(msg, "/test/link") {
		t.Errorf("the error should name the path and field: %s", msg)
	}
	msg = f.refused("add", "/test/link", "name=x", "bogus=1")
	if !strings.Contains(msg, "bogus") {
		t.Errorf("%s", msg)
	}
	if !strings.Contains(f.ok("diff"), `"pending": 0`) {
		t.Error("refused writes should stage nothing")
	}
	f.refused("set", "/test/nope", "x", "a=b")
	f.refused("frobnicate")
	f.refused("commit", "mesage=typo")
	f.refused("safe-mode", "on", "timeout")
	// Positive control.
	f.ok("set", "/test/link", "wan0", "mtu=1400")
}

// Values are typed from the schema, and errors name the rule.
func TestTypedValues(t *testing.T) {
	f := newFixture(t)
	f.base()
	f.ok("set", "/test/link", "wan0", "mtu=1400", "disabled=yes", "speed=1g")
	got := f.ok("get", "/test/link", "wan0", "--candidate")
	for _, want := range []string{`"mtu": 1400`, `"disabled": true`, `"speed": "1g"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s isn't in %s", want, got)
		}
	}
	f.ok("discard")
	if msg := f.refused("set", "/test/link", "wan0", "mtu=99999"); !strings.Contains(msg, "mtu=99999") || !strings.Contains(msg, "between 68 and 9000") {
		t.Errorf("%s", msg)
	}
	if msg := f.refused("set", "/test/link", "wan0", "disabled=maybe"); !strings.Contains(msg, "true or false") {
		t.Errorf("%s", msg)
	}
	f.ok("set", "/test/daemon", "timeout=90m", "buffer=128K", "rate=890M")
	d := f.ok("get", "/test/daemon", "--candidate")
	for _, want := range []string{`"timeout": "1h30m"`, `"buffer": 131072`, `"rate": 890000000`} {
		if !strings.Contains(d, want) {
			t.Errorf("%s isn't in %s", want, d)
		}
	}
}

// IPv6 through the command line: colons, brackets, slashes, and a percent sign, in any
// spelling, ending up canonical, with nothing mangled on the way.
func TestIPv6OnTheCommandLine(t *testing.T) {
	f := newFixture(t)
	f.base()
	f.ok("add", "/test/route", "dst=2001:DB8:1:0::/64", "via=tun0")
	f.ok("set", "/test/tunnel", "tun0",
		"peer-endpoint=[2001:DB8:0::2]:51820",
		"address=2001:DB8::1/64",
		"dns=2001:DB8::53,2001:db8:0:0::54,192.0.2.53")
	f.ok("set", "/test/route", "2001:0DB8:0001::/64", "gateway=FE80::1%eth0")
	f.ok("commit")

	// Selected in another spelling, including with its slash.
	got := f.ok("get", "/test/route", "2001:db8:1:0:0::/64")
	for _, want := range []string{`"dst": "2001:db8:1::/64"`, `"gateway": "fe80::1%eth0"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s isn't in %s", want, got)
		}
	}
	tun := f.ok("get", "/test/tunnel", "tun0")
	for _, want := range []string{`"peer-endpoint": "[2001:db8::2]:51820"`, `"address": "2001:db8::1/64"`, `"2001:db8::53"`, `"2001:db8::54"`, `"192.0.2.53"`} {
		if !strings.Contains(tun, want) {
			t.Errorf("%s isn't in %s", want, tun)
		}
	}
	if o, ok := f.Kernel.Object("tunnel/tun0"); !ok || o.Attrs["endpoint"] != "[2001:db8::2]:51820" {
		t.Errorf("%+v", o)
	}
	// Respelling is no change, by any route.
	if out := f.ok("set", "/test/tunnel", "tun0", "peer-endpoint=[2001:0db8::2]:51820"); !strings.Contains(out, `"changed": false`) {
		t.Errorf("%s", out)
	}
	if !strings.Contains(f.ok("diff"), `"pending": 0`) {
		t.Error("respelling should give no diff")
	}

	for _, bad := range [][]string{
		{"set", "/test/tunnel", "tun0", "peer-endpoint=2001:db8::1:51820"}, // needs brackets
		{"set", "/test/tunnel", "tun0", "peer-endpoint=[2001:db8::1]"},     // no port
		{"set", "/test/tunnel", "tun0", "address=fe80::1%eth0/64"},         // a zone in a prefix
		{"add", "/test/route", "dst=fe80::%eth0/64", "via=tun0"},           // same
		{"add", "/test/route", "dst=2001:db8::1/64", "via=tun0"},           // host bits
		{"add", "/test/route", "dst=2001:db8::g/64", "via=tun0"},           // not hex
		{"set", "/test/tunnel", "tun0", "dns=2001:DB8::53,2001:db8:0::53"}, // one address, twice
		{"add", "/test/policy", "name=p", "action=drop", "source-range=2001:db8::9-2001:db8::1"},
		{"add", "/test/policy", "name=p", "action=drop", "source-range=192.0.2.1-2001:db8::1"},
	} {
		f.refused(bad...)
	}
	f.ok("add", "/test/policy", "name=p", "action=drop", "source-range=2001:DB8::1-2001:db8:0::9")
	if got := f.ok("get", "/test/policy", "p", "--candidate"); !strings.Contains(got, `"source-range": "2001:db8::1-2001:db8::9"`) {
		t.Errorf("%s", got)
	}
	f.ok("discard")

	// Removing by another spelling.
	f.ok("remove", "/test/route", "2001:0DB8:1::/64")
	f.ok("commit")
	if _, ok := f.Kernel.Object("route/2001:db8:1::/64"); ok {
		t.Error("the route should be gone")
	}
}

// A candidate belongs to the user, so one process can stage and a later one commit.
func TestCandidateAcrossProcesses(t *testing.T) {
	f := newFixture(t)
	f.base()
	f.ok("set", "/test/link", "wan0", "mtu=1400")
	f.ok("set", "/test/link", "wan0", "alias=uplink")
	if !strings.Contains(f.ok("diff"), `"name": "alias"`) {
		t.Error("the second process should see the first's change")
	}
	f.ok("commit", "message=two steps")
	if o, _ := f.Kernel.Object("link/wan0"); o.Attrs["mtu"] != "1400" || o.Attrs["alias"] != "uplink" {
		t.Errorf("%+v", o)
	}
}

// T-SCHEMA-2 on the CLI: every object's commands work, generated from the schema, so a
// new object needs no change here.
func TestEveryObjectHasWorkingCommands(t *testing.T) {
	reg, err := testbox.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		t.Run(path, func(t *testing.T) {
			f := newFixture(t)
			f.ok("get", path)
			if o.View {
				// Rows come from the core or the kernel, and a write is refused.
				f.refused("add", path)
				return
			}
			if o.Kind == schema.Singleton {
				// A-128: a change to how management is reached commits with a confirm.
				commitWords := []string{"commit"}
				if path == system.SSHServicePath {
					commitWords = append(commitWords, "confirm=5m")
				}
				f.ok("status", path)
				if path == system.SSHServicePath {
					// The change the confirm is for: the example change is whichever field comes first, which
					// is no longer the one that changes how management is reached.
					f.ok("set", path, "port=2222")
				} else if fd, v, ok := schema.ExampleChange(o); ok {
					f.ok("set", path, fd.Name+"="+cliText(v))
				}
				f.ok("diff")
				f.ok("commit", "check")
				if path == system.SSHServicePath {
					f.refused("commit")
				}
				f.ok(commitWords...)
				if path == system.SSHServicePath {
					f.ok("commit-confirm")
				}
				if fd, _, ok := schema.ExampleChange(o); ok {
					f.ok("unset", path, fd.Name)
					f.ok(commitWords...)
				}
				return
			}
			words := []string{"add", path}
			for name, v := range exampleRowWithDeps(f, o) {
				words = append(words, name+"="+cliText(v))
			}
			out := f.ok(words...)
			var created struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal([]byte(out), &created); err != nil || created.ID == "" {
				t.Fatalf("%q: %v", out, err)
			}
			f.ok("commit")
			f.ok("get", path)
			f.ok("get", path, created.ID)
			f.ok("get", path, created.ID, "--effective")
			f.ok("status", path, created.ID)
			if fd, v, ok := schema.ExampleChange(o); ok {
				f.ok("set", path, created.ID, fd.Name+"="+cliText(v))
				f.ok("commit")
				f.ok("unset", path, created.ID, fd.Name)
				f.ok("commit")
			}
			if o.Kind == schema.Ordered {
				words := []string{"add", path}
				for name, v := range schema.ExampleRow(o, func(string) (string, bool) { return "", false }) {
					if name == o.Key {
						words = append(words, name+"=second")
					} else {
						words = append(words, name+"="+cliText(v))
					}
				}
				f.ok(words...)
				f.ok("move", path, created.ID, "before=second")
				f.ok("commit")
			}
			f.ok("remove", path, created.ID)
			f.ok("commit")
			f.refused("get", path, created.ID)
		})
	}
}

// exampleRowWithDeps commits what a row refers to, then returns its example values.
func exampleRowWithDeps(f *fixture, o *schema.Object) map[string]schema.Value {
	f.t.Helper()
	return schema.ExampleRow(o, func(target string) (string, bool) {
		t := f.Registry.Object(target)
		words := []string{"add", target}
		for name, v := range exampleRowWithDeps(f, t) {
			words = append(words, name+"="+cliText(v))
		}
		out := f.ok(words...)
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(out), &created); err != nil {
			f.t.Fatal(err)
		}
		f.ok("commit")
		return created.ID, true
	})
}

func cliText(v schema.Value) string {
	if items := v.Items(); items != nil {
		parts := make([]string, len(items))
		for i, it := range items {
			parts[i] = cliText(it)
		}
		return strings.Join(parts, ",")
	}
	if s := v.Str(); s != "" {
		return s
	}
	return v.String()
}

// The real thing the CLI does for safe mode: hold a connection open, and let it close.
func TestInteractiveSafeModeReverts(t *testing.T) {
	f := newFixture(t)
	f.base()
	script := `
# one session for the whole conversation
safe-mode on
set /test/link wan0 mtu=1400
commit message="under the guard"
`
	var out, errb bytes.Buffer
	if code := run([]string{"--socket", f.sock}, strings.NewReader(script), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if o, _ := f.Kernel.Object("link/wan0"); o.Attrs["mtu"] != "1400" {
		t.Fatalf("%+v", o)
	}
	if h := f.Engine.SafeModeStatus(); h == nil || h.Commits != 1 {
		t.Fatalf("%+v", h)
	}
	// The process has ended, so its connection has gone. Wait for the server to notice,
	// by moving the clock on and ticking, the way the daemon's loop does.
	deadline := time.Now().Add(10 * time.Second)
	for f.Engine.SafeModeStatus() != nil && time.Now().Before(deadline) {
		f.Clock.Advance(time.Minute)
		f.Engine.Tick(context.Background())
		time.Sleep(5 * time.Millisecond)
	}
	if f.Engine.SafeModeStatus() != nil {
		t.Fatal("the guard should revert after its session goes")
	}
	if o, _ := f.Kernel.Object("link/wan0"); o.Attrs["mtu"] != "1500" {
		t.Errorf("not reverted: %+v", o)
	}
}

func TestInteractiveStopsAtTheFirstError(t *testing.T) {
	f := newFixture(t)
	f.base()
	script := "set /test/link wan0 alias=one\nset /test/link wan0 bogus=1\nset /test/link wan0 alias=two\n"
	var out, errb bytes.Buffer
	if code := run([]string{"--socket", f.sock}, strings.NewReader(script), &out, &errb); code == 0 {
		t.Fatal("should have failed")
	}
	if !strings.Contains(errb.String(), "bogus") {
		t.Errorf("%s", errb.String())
	}
	got := f.ok("get", "/test/link", "wan0", "--candidate")
	if !strings.Contains(got, `"alias": "one"`) || strings.Contains(got, `"two"`) {
		t.Errorf("it should have stopped at the error: %s", got)
	}
}

func TestQuotedValues(t *testing.T) {
	words, err := tokenize(`commit message="two words and \"quotes\"" check`)
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 3 || words[1] != `message=two words and "quotes"` || words[2] != "check" {
		t.Fatalf("%q", words)
	}
	if _, err := tokenize(`set x="never closed`); err == nil {
		t.Fatal("an unclosed quote should be an error")
	}
	// A bracketed, percent-holding address is one word.
	words, err = tokenize(`set /test/route 2001:db8::/32 gateway=fe80::1%eth0 endpoint=[2001:db8::1]:53`)
	if err != nil || len(words) != 5 || words[3] != "gateway=fe80::1%eth0" || words[4] != "endpoint=[2001:db8::1]:53" {
		t.Fatalf("%v %q", err, words)
	}
}

// Export and import through the CLI, with files, with IPv6 and with secrets.
func TestExportImportFiles(t *testing.T) {
	f := newFixture(t)
	f.base()
	f.ok("set", "/test/tunnel", "tun0", "peer-endpoint=[2001:DB8::2]:51820", "peer-key=a-secret-value-here")
	f.ok("add", "/test/route", "dst=2001:DB8:1::/48", "via=tun0")
	f.ok("commit")
	text := f.ok("export")
	if !strings.Contains(text, "peer-endpoint=[2001:db8::2]:51820") || !strings.Contains(text, "dst=2001:db8:1::/48") {
		t.Errorf("%s", text)
	}
	if strings.Contains(text, "a-secret-value-here") {
		t.Error("a secret is in the text export")
	}
	if !strings.Contains(text, "peer-key=secret:") {
		t.Errorf("the export should hold a reference: %s", text)
	}
	plain := f.ok("export", "json")
	if strings.Contains(plain, "a-secret-value-here") {
		t.Error("a secret is in the JSON export")
	}
	file := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(file, []byte(plain), 0o600); err != nil {
		t.Fatal(err)
	}
	// Reading it back onto the same box changes nothing.
	f.ok("import", file)
	if !strings.Contains(f.ok("diff"), `"pending": 0`) {
		t.Error("importing what's running should give no diff")
	}
	// A passphrase carries secrets to a new box.
	passFile := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(passFile, []byte("a long export passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A passphrase as an argument would be in the process list: it is refused.
	if msg := f.refused("export-secrets", "a long export passphrase"); !strings.Contains(msg, "passphrase-file") {
		t.Errorf("a passphrase argument: %s", msg)
	}
	sealed := f.ok("export-secrets", "passphrase-file="+passFile)
	if strings.Contains(sealed, "a-secret-value-here") {
		t.Error("a secret is in the clear in a passphrase export")
	}
	if err := os.WriteFile(file, []byte(sealed), 0o600); err != nil {
		t.Fatal(err)
	}
	other := newFixture(t)
	if msg := other.refused("import", file, "a long export passphrase"); !strings.Contains(msg, "passphrase-file") {
		t.Errorf("a passphrase argument to import: %s", msg)
	}
	other.ok("import", file, "passphrase-file="+passFile)
	other.ok("commit")
	if o, ok := other.Kernel.Object("tunnel/tun0"); !ok || o.Attrs["endpoint"] != "[2001:db8::2]:51820" || o.Attrs["key-hash"] == "" {
		t.Errorf("%+v", o)
	}
	// Bad file: an unknown field in it is refused here as everywhere.
	if err := os.WriteFile(file, []byte(strings.Replace(plain, `"objects"`, `"objects2":{},"objects"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg := other.refused("import", file); !strings.Contains(msg, "objects2") {
		t.Errorf("%s", msg)
	}
}

func TestOtherCommands(t *testing.T) {
	f := newFixture(t)
	f.base()
	f.ok("set", "/test/link", "wan0", "mtu=1400")
	if out := f.ok("commit", "check"); !strings.Contains(out, `"status": "ok"`) {
		t.Errorf("%s", out)
	}
	f.ok("commit", "message=m")
	if out := f.ok("history", "1"); !strings.Contains(out, `"message": "m"`) {
		t.Errorf("%s", out)
	}
	if out := f.ok("history-diff", "1", "2"); !strings.Contains(out, `"mtu"`) {
		t.Errorf("%s", out)
	}
	f.ok("rollback", "1", "check")
	f.ok("rollback", "1")
	if o, _ := f.Kernel.Object("link/wan0"); o.Attrs["mtu"] != "1500" {
		t.Errorf("%+v", o)
	}
	if out := f.ok("verify"); !strings.Contains(out, `"ok": true`) {
		t.Errorf("%s", out)
	}
	if out := f.ok("audit"); !strings.Contains(out, "commit.applied") {
		t.Errorf("%s", out)
	}
	if !json.Valid([]byte(f.ok("schema"))) || !json.Valid([]byte(f.ok("openapi"))) || !json.Valid([]byte(f.ok("whoami-status"))) {
		t.Error("should be JSON")
	}
	f.ok("safe-mode", "status")
	f.refused("safe-mode", "on") // no session in a one-shot, and that's refused
	if out := f.ok("session"); !schema.ValidID(strings.TrimSpace(out)) {
		t.Errorf("%q", out)
	}
	f.ok("help")
	// A socket with nothing on it fails, and doesn't hang.
	var o, e bytes.Buffer
	if code := run([]string{"--socket", filepath.Join(t.TempDir(), "none"), "schema"}, strings.NewReader(""), &o, &e); code == 0 {
		t.Error("should fail")
	}
}

// A script's line can be longer than bufio's 64 KiB: an alias's entries in one line run to megabytes
// (the scaling step's 100,000 a family). A 200 KiB value reaches the server, which judges it (this
// test's field takes 64 bytes); the control, a line past the limit, never leaves the CLI.
func TestAScriptLineCanBeLong(t *testing.T) {
	f := newFixture(t)
	f.base()
	try := func(n int) string {
		var out, errb bytes.Buffer
		run([]string{"--socket", f.sock}, strings.NewReader("set /test/link wan0 alias="+strings.Repeat("a", n)+"\n"), &out, &errb)
		return errb.String()
	}
	if e := try(200 << 10); !strings.Contains(e, "must be at most 64 bytes") {
		t.Errorf("a 200 KiB line didn't reach the server: %.300s", e)
	}
	if e := try(maxScriptLine); !strings.Contains(e, "token too long") {
		t.Errorf("a line past the limit: %.300s", e)
	}
}

// The CLI tells a script of /path lines from M2's commands by the first character of its first line.
// A first line longer than the peek (an upload's base64 chunk, 8 MiB at most) was read as nothing and
// answered `unknown command "/system/..."`, found on a real box. The control is a short first line.
func TestAPathScriptWithALongFirstLine(t *testing.T) {
	f := newFixture(t)
	f.base()
	try := func(n int) string {
		var out, errb bytes.Buffer
		run([]string{"--socket", f.sock}, strings.NewReader("/test/link set wan0 alias="+strings.Repeat("a", n)+"\n"), &out, &errb)
		return errb.String()
	}
	if e := try(10); strings.Contains(e, "unknown command") || strings.Contains(e, "must be at most") {
		t.Errorf("control, a short /path line: %.300s", e)
	}
	if e := try(200 << 10); !strings.Contains(e, "must be at most 64 bytes") {
		t.Errorf("a 200 KiB /path first line didn't reach the server: %.300s", e)
	}
}

// The sessions a conversation makes end with it. Control: the session exists while the script
// runs (the script's own `session`-less commands need one) and is gone afterwards.
func TestInteractiveEndsItsSession(t *testing.T) {
	f := newFixture(t)
	f.base()
	before := sessions(f)
	var out, errb bytes.Buffer
	script := "set /test/link wan0 mtu=1400\ndiscard\n"
	if code := run([]string{"--socket", f.sock}, strings.NewReader(script), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if n := sessions(f); n != before {
		t.Errorf("%d sessions after the conversation, %d before: it did not end its own", n, before)
	}
	// Control: the one-shot `session` command makes one that stays, as it says.
	f.ok("session")
	if n := sessions(f); n != before+1 {
		t.Errorf("control: %d sessions after `session`, want %d", n, before+1)
	}
}

// What the box says reaches the terminal through termsafe: a control character is shown, not
// obeyed. Control: ordinary text, newlines and tabs pass untouched.
func TestClientOutputIsTerminalSafe(t *testing.T) {
	var out, errb bytes.Buffer
	c := newClient("/nonexistent", &out, &errb)
	c.stdout.Write([]byte("name: \x1b[2J\x1b]0;owned\x07 ok\n\tnext\n"))
	c.stderr.Write([]byte("bad \x1b[31m"))
	if strings.ContainsAny(out.String()+errb.String(), "\x1b\x07") {
		t.Errorf("control characters reached the terminal: %q %q", out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "ok\n\tnext\n") {
		t.Errorf("control: ordinary text changed: %q", out.String())
	}
}

// sessions counts the fixture's sessions on every channel the simple client can have.
func sessions(f *fixture) int {
	return f.Engine.SessionCount("api") + f.Engine.SessionCount("cli") + f.Engine.SessionCount("")
}
