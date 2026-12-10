package cli

import (
	"bytes"
	"fmt"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/termsafe"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/testbox"
)

type fixture struct {
	*testbox.Box
	t    *testing.T
	sock string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, testbox.With{})
}

func newFixtureWith(t *testing.T, w testbox.With) *fixture {
	t.Helper()
	return newFixtureWrapped(t, w, nil)
}

// newFixtureWrapped serves the API through wrap, which sees every request the CLI makes.
func newFixtureWrapped(t *testing.T, w testbox.With, wrap func(http.Handler) http.Handler, tune ...func(*commit.Options)) *fixture {
	t.Helper()
	b := testbox.NewWith(t, w, tune...)
	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return testbox.Admin("alice"), nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "cl")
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
	h := srv.Handler()
	if wrap != nil {
		h = wrap(h)
	}
	go func() { done <- api.Serve(ctx, l, h) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return &fixture{Box: b, t: t, sock: sock}
}

// session is one CLI session with no terminal, as ssh <box> 'cmd' or a script has.
type session struct {
	*CLI
	out, errb *bytes.Buffer
	t         *testing.T
}

func (f *fixture) session() *session {
	f.t.Helper()
	var out, errb bytes.Buffer
	c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Via: "ssh", Source: "192.0.2.10"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(c.Close)
	return &session{CLI: c, out: &out, errb: &errb, t: f.t}
}

func (s *session) ok(line string) string {
	s.t.Helper()
	s.out.Reset()
	if err := s.Run(line); err != nil {
		s.t.Fatalf("%s: %v", line, err)
	}
	return s.out.String()
}

func (s *session) code(line string) (int, string) {
	s.t.Helper()
	s.out.Reset()
	err := s.Run(line)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return CodeOf(err), msg
}

func setup(t *testing.T) (*fixture, *session) {
	f := newFixture(t)
	s := f.session()
	s.ok("/test/link add name=wan0 mtu=1400")
	s.ok("/test/link add name=lan0 mtu=1500")
	s.ok("/test/link add name=lan1 mtu=9000 alias=\"backup link\"")
	s.ok("/test/tunnel add name=tun0 parent=wan0")
	s.ok("/test/route add dst=2001:DB8:1::/48 via=tun0")
	s.ok("/test/route add dst=192.0.2.0/24 via=tun0")
	if out := s.ok("/commit message=base"); !strings.Contains(out, "applied") {
		t.Fatalf("commit: %q", out)
	}
	return f, s
}

// Navigation: absolute paths, spaces or slashes, relative words and .., and the menus.
func TestNavigation(t *testing.T) {
	_, s := setup(t)
	s.ok("/test")
	if s.Cwd() != "/test" {
		t.Fatalf("cwd %s", s.Cwd())
	}
	s.ok("link")
	if s.Cwd() != "/test/link" {
		t.Fatalf("cwd %s", s.Cwd())
	}
	if out := s.ok("print count-only"); out != "3\n" {
		t.Errorf("relative print: %q", out)
	}
	s.ok("..")
	if s.Cwd() != "/test" {
		t.Fatalf("cwd %s", s.Cwd())
	}
	if out := s.ok("/test route print count-only"); out != "2\n" {
		t.Errorf("spaces for slashes: %q", out)
	}
	s.ok("/")
	if s.Cwd() != "/" {
		t.Errorf("cwd %s", s.Cwd())
	}
}

// T-CLI-9: where, with each operator, against rows that must and mustn't match.
func TestWhere(t *testing.T) {
	_, s := setup(t)
	for expr, want := range map[string]string{
		"mtu<1500":                              "1",
		"mtu<=1500":                             "2",
		"mtu>1500":                              "1",
		"mtu>=1400 and mtu!=9000":               "2",
		"mtu=1500 or mtu=9000":                  "2",
		"not mtu=1500":                          "2",
		"name~^lan":                             "2",
		"name~^lan mtu>1500":                    "1",
		"(name=wan0 or name=lan0) and mtu>1450": "1",
		"alias=\"backup link\"":                 "1",
		"disabled=no":                           "3",
	} {
		if out := s.ok("/test/link print count-only where " + expr); strings.TrimSpace(out) != want {
			t.Errorf("where %s: %q, want %s", expr, out, want)
		}
	}
	// in on addresses, in any spelling, and an IPv4 prefix in mapped form or not.
	for expr, want := range map[string]string{
		"dst in 2001:DB8::/32":              "1",
		"dst in 2001:0db8:0001::/48":        "1",
		"dst in 2001:db8:2::/48":            "0",
		"dst in 192.0.0.0/8":                "1",
		"dst in 198.51.100.0/24":            "0",
		"dst=2001:db8:0001:0::/48":          "1",
		"dst in 192.0.2.0/24,2001:db8::/32": "2",
	} {
		if out := s.ok("/test/route print count-only where " + expr); strings.TrimSpace(out) != want {
			t.Errorf("where %s: %q, want %s", expr, out, want)
		}
	}
	if code, _ := s.code("/test/link print where mtu<lots"); code != ExitUsage {
		t.Errorf("a bad value: exit %d", code)
	}
	if code, _ := s.code("/test/link print where nosuch=1"); code != ExitUsage {
		t.Errorf("an unknown field: exit %d", code)
	}
}

// Numbers come from the last print of that menu, and name what it showed.
func TestSelectorNumbers(t *testing.T) {
	_, s := setup(t)
	if code, _ := s.code("/test/route set 0 via=tun0"); code != ExitUsage {
		t.Errorf("a number with no print: %d", code)
	}
	out := s.ok("/test/link print where name~^lan sort=-mtu")
	if !strings.Contains(out, "lan1") || strings.Index(out, "lan1") > strings.Index(out, "lan0") {
		t.Fatalf("sorted print: %s", out)
	}
	s.ok("/test/link set 1 mtu=1300") // 1 is lan0, in that print
	if got := s.ok("/test/link get lan0 mtu"); got != "1300\n" {
		t.Errorf("set 1 changed the wrong row: lan0 is %q", got)
	}
	if got := s.ok("/test/link get lan1 mtu"); got != "9000\n" {
		t.Errorf("lan1 changed: %q", got)
	}
	if code, _ := s.code("/test/link set 2 mtu=1300"); code != ExitUsage {
		t.Errorf("a number past the print: %d", code)
	}
	// A filtered print's numbers are its own.
	s.ok("/test/link print where name=wan0")
	s.ok("/test/link set 0 mtu=1450")
	if got := s.ok("/test/link get wan0 mtu"); got != "1450\n" {
		t.Errorf("filtered numbering: %q", got)
	}
	// A bulk set says how many rows it staged only with a terminal; it stages them all.
	s.ok("/test/link set where mtu>1000 disabled=yes")
	if got := s.ok("/test/link print count-only where disabled=yes"); got != "3\n" {
		t.Errorf("bulk set: %q", got)
	}
}

func TestPrintForms(t *testing.T) {
	_, s := setup(t)
	s.ok("/test/link set wan0 mtu=1380")
	s.ok("/test/link add name=lan9")
	table := s.ok("/test/link print")
	if !strings.Contains(table, "~") || !strings.Contains(table, "+") {
		t.Errorf("candidate marks:\n%s", table)
	}
	if run := s.ok("/test/link print running"); strings.Contains(run, "lan9") {
		t.Errorf("print running shows the candidate:\n%s", run)
	}
	terse := s.ok("/test/link print terse")
	if !strings.Contains(terse, "name=wan0 mtu=1380") || strings.Count(terse, "\n") != 4 {
		t.Errorf("terse:\n%s", terse)
	}
	if detail := s.ok("/test/link print detail verbose"); !strings.Contains(detail, "(default)") {
		t.Errorf("verbose shows no defaults:\n%s", detail)
	}
	if detail := s.ok("/test/link print detail"); strings.Contains(detail, "(default)") {
		t.Errorf("detail shows defaults:\n%s", detail)
	}
	if js := s.ok("/test/link print json"); !strings.HasPrefix(strings.TrimSpace(js), "{") {
		t.Errorf("json: %s", js)
	}
	// Addresses are never cut in a table, however long.
	if r := s.ok("/test/route print"); !strings.Contains(r, "2001:db8:1::/48") {
		t.Errorf("route table:\n%s", r)
	}
	if got := s.ok("/test/route get 2001:0DB8:1::/48 via"); got != "tun0\n" {
		t.Errorf("get by another spelling of the key: %q", got)
	}
}

// Exit codes (05-cli), each for its case.
func TestExitCodes(t *testing.T) {
	_, s := setup(t)
	if code, msg := s.code("/test/link prnt"); code != ExitUsage || !strings.Contains(msg, "print") {
		t.Errorf("a typo: %d %s", code, msg)
	}
	if code, msg := s.code("/commit confirm"); code != ExitUsage || !strings.Contains(msg, "/confirm") {
		t.Errorf("/commit confirm with no time: %d %s", code, msg)
	}
	if code, _ := s.code("/test/link set wan0 mtu=lots"); code != ExitError {
		t.Errorf("a bad value: %d", code)
	}
	if code, _ := s.code("/test/link set wan0 mut=1400"); code != ExitUsage {
		t.Errorf("an unknown field: %d", code)
	}
	// Abbreviations are refused without a terminal.
	if code, _ := s.code("/test/link pri"); code != ExitUsage {
		t.Errorf("an abbreviation in a script: %d", code)
	}
	if code, _ := s.code("/test/link print"); code != ExitOK {
		t.Errorf("the control: %d", code)
	}
	// /system/service/ssh's port needs a confirm (A-128): 3, then with one, 0.
	s.ok("/system/service/ssh set port=2222")
	if code, msg := s.code("/commit"); code != ExitRefused || !strings.Contains(msg, "confirm") {
		t.Errorf("a management change with no confirm: %d %s", code, msg)
	}
	if code, msg := s.code("/commit confirm=5m"); code != ExitOK {
		t.Errorf("with a confirm: %d %s", code, msg)
	}
	if code, msg := s.code("/confirm"); code != ExitOK {
		t.Errorf("/confirm: %d %s", code, msg)
	}
}

// T-CLI-3: a secret's value never reaches history, and the rest of the line does.
func TestSecretsOutOfHistory(t *testing.T) {
	_, s := setup(t)
	pw := "Pw-" + strings.Repeat("q9", 7)
	s.remember(`/system/user add name=bob group=read allowed-address=192.0.2.0/24 password=` + pw)
	s.remember(`/export json passphrase="a long passphrase here"`)
	h := strings.Join(s.history, "\n")
	if strings.Contains(h, pw) || strings.Contains(h, "long passphrase") {
		t.Fatalf("a secret in history: %s", h)
	}
	if !strings.Contains(h, "password=(secret)") || !strings.Contains(h, "allowed-address=192.0.2.0/24") {
		t.Errorf("history: %s", h)
	}
}

// T-CLI-3 with a held paste (A-4429): the lines of a paste reach history one by one through the same rule, so a
// secret in one of them is absent from history and the other lines, IPv4 and IPv6, are there.
func TestPastedSecretsOutOfHistory(t *testing.T) {
	_, s := setup(t)
	pw := "Pw-" + strings.Repeat("z7", 7)
	paste := "\x1b[200~/ip/address add address=192.0.2.1/24 interface=x\r" +
		"/system/user add name=bob group=read password=" + pw + "\r" +
		"/ipv6/address add address=2001:db8::1/64 interface=x\x1b[201~\r"
	term, _ := fakeTerminal(paste)
	for {
		l, err := term.ReadLine("> ", Handlers{})
		if err != nil {
			break
		}
		s.remember(l.Text)
	}
	h := strings.Join(s.history, "\n")
	if strings.Contains(h, pw) {
		t.Fatalf("a pasted secret in history: %s", h)
	}
	if !strings.Contains(h, "password=(secret)") || !strings.Contains(h, "192.0.2.1/24") || !strings.Contains(h, "2001:db8::1/64") || len(s.history) != 3 {
		t.Errorf("history: %q", s.history)
	}
}

// A script's leftover candidate is discarded at its end, unless it says /candidate keep.
func TestScriptLeftovers(t *testing.T) {
	f, s := setup(t)
	s.ok("/test/link set wan0 mtu=1300")
	cand := s.c.Candidate
	s.Close()
	if !strings.Contains(s.errb.String(), "discarded") {
		t.Errorf("stderr: %q", s.errb.String())
	}
	s2 := f.session()
	if list, _ := s2.candidates(); len(list) != 0 {
		t.Errorf("a script's candidate %s outlived it: %v", cand, list)
	}
	s2.ok("/test/link set wan0 mtu=1301")
	s2.ok("/candidate keep")
	s2.Close()
	s3 := f.session()
	if list, _ := s3.candidates(); len(list) != 1 || list[0].Pending != 1 {
		t.Errorf("/candidate keep didn't: %v", list)
	}
	s3.ok("/candidate attach " + list0(s3))
	if got := s3.ok("/test/link get wan0 mtu"); got != "1301\n" {
		t.Errorf("reattached candidate: %q", got)
	}
	s3.ok("/candidate keep")
	s3.Close()
	// A candidate with nothing left in it goes too (found on the lab: a set to the value it had
	// left one open, which held back update-policy=auto). The kept one above is the control.
	s4 := f.session()
	orig := strings.TrimSpace(s4.ok("/test/link get wan0 mtu"))
	s4.ok("/test/link set wan0 mtu=" + orig)
	s4.Close()
	s5 := f.session()
	if list, _ := s5.candidates(); len(list) != 1 {
		t.Errorf("an empty script candidate outlived it: %v", list)
	}
}

func list0(s *session) string {
	l, _ := s.candidates()
	return l[0].ID
}

// T-CLI-7 through the CLI: export, re-import, empty diff; with one change, exactly that.
func TestExportImportThroughTheCLI(t *testing.T) {
	f, s := setup(t)
	text := s.ok("/export")
	if !strings.HasPrefix(text, "# Flintwall config") {
		t.Fatalf("export: %s", text)
	}
	s2 := f.session()
	// An import of nothing is refused, as it would remove everything.
	if code := s2.Script(strings.NewReader("/import\n")); code == ExitOK {
		t.Fatal("an empty whole-config import was taken")
	}
	// The import reads stdin after the command: a fresh session with the file after it.
	var out, errb bytes.Buffer
	c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Via: "ssh"})
	if err != nil {
		t.Fatal(err)
	}
	if code := c.Script(strings.NewReader("/import\n" + text)); code != ExitOK {
		t.Fatalf("import: %d %s", code, errb.String())
	}
	if c.c.Candidate == "" {
		t.Fatal("the import staged nothing at all, not even an empty candidate")
	}
	out.Reset()
	c.Run("/diff")
	if strings.TrimSpace(out.String()) != "" {
		t.Errorf("re-import made a diff:\n%s", out.String())
	}
	c.keep = true
	c.Close()

	changed := strings.Replace(text, "mtu=1400", "mtu=1401", 1)
	var out2, errb2 bytes.Buffer
	c2, _ := New(Options{Socket: f.sock, Stdout: &out2, Stderr: &errb2, Via: "ssh"})
	if code := c2.Script(strings.NewReader("/import\n" + changed)); code != ExitOK {
		t.Fatalf("import: %d %s", code, errb2.String())
	}
	out2.Reset()
	c2.Run("/diff detail")
	d := out2.String()
	if strings.Count(d, "\n~ ")+strings.Count("\n"+d, "\n~ ") < 1 || !strings.Contains(d, "1400 -> 1401") || strings.Count(d, "/test/") != 1 {
		t.Errorf("one change by hand:\n%s", d)
	}
	c2.Close()
	// The subtree's own export, from its menu.
	if sub := s.ok("/test/route export"); strings.Contains(sub, "/test/link") || !strings.Contains(sub, "/test/route add") {
		t.Errorf("subtree export:\n%s", sub)
	}
}

// T-CLI-1: completion and help come from the schema and the rows there are.
func TestCompletionAndHelp(t *testing.T) {
	_, s := setup(t)
	check := func(line string, want ...string) {
		t.Helper()
		_, got := s.Complete(line)
		for _, w := range want {
			if !contains(got, w) {
				t.Errorf("Tab after %q: %v, missing %s", line, got, w)
			}
		}
	}
	check("/test/li", "/test/link")
	check("/te", "/test")
	check("/com", "/commit")
	check("/test/link ", "print", "add", "set", "..")
	check("/test/link set wan0 m", "mtu=")
	check("/test/tunnel add parent=", "parent=wan0")
	check("/test/link print ", "where", "detail", "count-only")
	if _, got := s.Complete("/test/link set wan0 zz"); len(got) != 0 {
		t.Errorf("nothing should complete zz: %v", got)
	}
	s.out.Reset()
	s.help(s.s.Find("/test/link"), []string{"add"})
	h := s.out.String()
	if !strings.Contains(h, "mtu=") || !strings.Contains(h, "name=") || !strings.Contains(h, "required") {
		t.Errorf("help for add:\n%s", h)
	}
	s.out.Reset()
	s.help(s.s.Find("/test/link"), []string{"set", "mtu="})
	if h := s.out.String(); !strings.Contains(h, "type:") || !strings.Contains(h, "impact:") {
		t.Errorf("help on a field:\n%s", h)
	}
}

func TestUndoAndDiscard(t *testing.T) {
	_, s := setup(t)
	s.ok("/test/link set wan0 mtu=1300")
	s.ok("/test/link add name=lan5")
	s.ok("/undo")
	if got := s.ok("/test/link print count-only"); got != "3\n" {
		t.Errorf("undo left the add: %q", got)
	}
	if got := s.ok("/test/link get wan0 mtu"); got != "1300\n" {
		t.Errorf("undo took more than the last edit: %q", got)
	}
	s.ok("/redo")
	if got := s.ok("/test/link print count-only"); got != "4\n" {
		t.Errorf("redo: %q", got)
	}
	s.ok("/test/route set 192.0.2.0/24 via=tun0 comment=x")
	s.ok("/discard /test/link")
	d := s.ok("/diff")
	if strings.Contains(d, "/test/link") || !strings.Contains(d, "/test/route") {
		t.Errorf("discard under a path:\n%s", d)
	}
}

// A-860: a where that matches no row is an error in a script, and a notice at the prompt. Each
// failing case has a positive control that matches, so a CLI that never matched would fail too.
func TestWhereNoMatch(t *testing.T) {
	f, s := setup(t)
	for _, tc := range []struct{ line, ctl string }{
		{"/test/link set where mtu=1234 alias=x", "/test/link set where mtu=1400 alias=x"},
		{"/test/link print where mtu=1234", "/test/link print where mtu=1400"},
		{"/test/link remove where mtu=1234", ""},
		{"/test/route set where dst in 198.51.100.0/24 via=tun0", "/test/route set where dst in 192.0.2.0/24 via=tun0"},
		{"/test/route print where dst in 2001:db8:2::/48", "/test/route print where dst in 2001:db8::/32"},
	} {
		code, msg := s.code(tc.line)
		if code != ExitError || !strings.Contains(msg, "no row matches where") || !strings.Contains(msg, "mtu=1234") && !strings.Contains(msg, "dst in") {
			t.Errorf("%s: exit %d %q", tc.line, code, msg)
		}
		if tc.ctl != "" {
			if code, msg := s.code(tc.ctl); code != 0 {
				t.Errorf("control %s: exit %d %q", tc.ctl, code, msg)
			}
		}
	}
	if s.pendingNow() == 0 {
		t.Errorf("the control set staged nothing")
	}
	// count-only reports the truth: 0 is a number, not a failure.
	if out := s.ok("/test/link print count-only where mtu=1234"); out != "0\n" {
		t.Errorf("count-only: %q", out)
	}
	// At the prompt it is a notice and the line succeeds.
	ts := f.termSession(f.sock)
	for _, line := range []string{"/test/link set where mtu=1234 alias=x", "/test/link print where mtu=1234", "/test/link remove where mtu=1234"} {
		out := ts.ok(line)
		if !strings.Contains(out, "notice:") || !strings.Contains(out, "no row matches where") {
			t.Errorf("interactive %s: %q", line, out)
		}
	}
	if out := ts.ok("/test/link set where mtu=1400 alias=y"); !strings.Contains(out, "staged on 1 rows") {
		t.Errorf("interactive control: %q", out)
	}
}

// A-860: where name= and where default-name= match an Ethernet row, which has default-name as a
// field and as a status, and may have no name set.
func TestWhereEthernetNames(t *testing.T) {
	f := newFixtureWith(t, testbox.With{Objects: []*schema.Object{&iface.Ethernet}})
	s := f.session()
	s.ok("/interface ethernet add default-name=eth7")
	s.ok("/interface ethernet add default-name=eth8 name=uplink")
	for expr, want := range map[string]string{
		"default-name=eth7":   "1",
		"default-name~^eth":   "2",
		"name=eth7":           "1",
		"name=uplink":         "1",
		"name=eth8":           "0",
		"default-name=eth8":   "1",
		"name~^(eth7|uplink)": "2",
	} {
		out, err := s.run("/interface ethernet print count-only where " + expr)
		if err != nil || strings.TrimSpace(out) != want {
			t.Errorf("where %s: %q %v, want %s", expr, out, err, want)
		}
	}
}

func (s *session) run(line string) (string, error) {
	s.out.Reset()
	err := s.Run(line)
	return s.out.String(), err
}

// The line is scrubbed by what the word may be taken for, not only by its exact name: a
// shortened name (the CLI takes a unique prefix) and a mistyped one (the line is kept before it runs)
// hide their values too, and in auto-commit mode the commit's message holds none of them. The controls:
// the same lines' other words stay, and a word that is neither stays whole.
func TestSecretsOutOfHistoryUnderAShortOrMistypedName(t *testing.T) {
	_, s := setup(t)
	for _, line := range []string{
		`/system/user set alice pass=hunter2-abc`,
		`/system/user set alice pasword=hunter2-abc`,
		`/system/user set alice passwor=hunter2-abc`,
		`/system/user set alice passphrase+=hunter2-abc`,
	} {
		s.remember(line)
	}
	s.remember(`/test/link set wan0 mtu=1300 alias=hunter2-abc2`)
	h := strings.Join(s.history, "\n")
	if strings.Contains(h, "hunter2-abc") && strings.Count(h, "hunter2-abc") != strings.Count(h, "hunter2-abc2") {
		t.Fatalf("a secret under another name is in history:\n%s", h)
	}
	if !strings.Contains(h, "pass=(secret)") || !strings.Contains(h, "pasword=(secret)") {
		t.Errorf("history:\n%s", h)
	}
	if !strings.Contains(h, "mtu=1300") || !strings.Contains(h, "alias=hunter2-abc2") {
		t.Errorf("a word that is not a secret's was scrubbed:\n%s", h)
	}
	if got := s.scrub(`/system/user set alice pass=hunter2-abc`); strings.Contains(got, "hunter2") {
		t.Errorf("what auto-commit puts in the message: %s", got)
	}
}

// An action argument that holds a secret as plain text is kept out of history, whatever the
// object's fields are called. The control: an argument with an ordinary name stays.
func TestActionSecretArgumentIsOutOfHistory(t *testing.T) {
	doc := `{"schema-version":1,"objects":[{"path":"/system/master-key","title":"Master key","kind":"singleton","fields":[],
		"actions":[{"name":"recover","help":"x","args":[{"name":"recovery-key","type":{"kind":"string"}},{"name":"reason","type":{"kind":"string"}}]}]}]}`
	sc, err := ParseSchema([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	c := &CLI{s: sc}
	got := c.scrub(`/system/master-key recover recovery-key=ABCD-EFGH-1234 reason=moved-disks`)
	if strings.Contains(got, "ABCD") || !strings.Contains(got, "recovery-key=(secret)") {
		t.Errorf("the recovery key is in history: %s", got)
	}
	if !strings.Contains(got, "reason=moved-disks") {
		t.Errorf("an ordinary argument was scrubbed: %s", got)
	}
}

// A script that attaches a candidate another session left leaves it as it found it, and its
// staged work stays. The control is the script's own candidate, which is still discarded.
func TestScriptThatAttachesLeavesTheCandidate(t *testing.T) {
	f, s := setup(t)
	s.ok("/test/link set wan0 mtu=1301")
	s.ok("/candidate keep")
	s.Close()
	s2 := f.session()
	id := list0(s2)
	s2.ok("/candidate attach " + id)
	s2.ok("/diff")
	s2.Close() // a script: no terminal
	s3 := f.session()
	if list, _ := s3.candidates(); len(list) != 1 || list[0].ID != id || list[0].Pending != 1 {
		t.Fatalf("the attached candidate did not survive the script: %v", list)
	}
	s3.ok("/test/link set wan0 mtu=1302") // a candidate this script made itself
	made := s3.c.Candidate
	s3.Close()
	s4 := f.session()
	for _, x := range func() []candInfo { l, _ := s4.candidates(); return l }() {
		if x.ID == made {
			t.Errorf("control: the script's own candidate outlived it")
		}
	}
}

// A word the schema allows (the marks that right-to-left text uses are allowed) written as an
// export line through the escaping writer reads back as the same value. The control is a plain word,
// which is written as it is.
func TestExportWordsSurviveTheEscapingWriter(t *testing.T) {
	for _, v := range []string{"plain", "a‎b", "a‏b", "a؜b", "شبكة‏اختبار"} {
		var b bytes.Buffer
		w := termsafe.Writer{W: &b}
		fmt.Fprint(w, "alias="+schema.QuoteWord(v, false))
		words, err := schema.Tokenize(b.String())
		if err != nil || len(words) != 1 {
			t.Fatalf("%q: %v %v", v, words, err)
		}
		if _, got, _ := strings.Cut(words[0], "="); got != v {
			t.Errorf("%q came back as %q", v, got)
		}
	}
	if got := schema.QuoteWord("plain", false); got != "plain" {
		t.Errorf("control: %q", got)
	}
}

// Words split from a line and joined again split into the same words, a quoted value with a
// space included. The control is a line with nothing to quote.
func TestQuoteArgsGivesBackTheWords(t *testing.T) {
	for _, line := range []string{
		`address=192.0.2.1 count=3`,
		`address=2001:db8::1 comment="a b c" iface="x y"`,
		`"two words" plain note='it''s'`,
	} {
		words, err := schema.Tokenize(line)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		again, err := schema.Tokenize(quoteArgs(words))
		if err != nil || !slices.Equal(words, again) {
			t.Errorf("%s: %q then %q (%v)", line, words, again, err)
		}
	}
}

// A restore from a plain export on another box can't carry a secret. The import says so at once on the
// terminal, naming the row and the field, counting what is missing, and the commit is refused. The
// controls: the box's own export goes back with no such notice, and no value is printed.
func TestImportOfAnotherBoxsPlainExportSaysSecretsAreMissing(t *testing.T) {
	f, s := setup(t)
	s.ok("/test/tunnel set tun0 peer-key=cli-restore-probe-key-0042")
	s.ok("/commit message=key")
	text := s.ok("/export")
	if !strings.Contains(text, "peer-key=secret:") || strings.Contains(text, "cli-restore-probe") {
		t.Fatalf("export: %s", text)
	}
	own := func(f *fixture) (int, string, *CLI) {
		var out, errb bytes.Buffer
		c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Via: "ssh"})
		if err != nil {
			t.Fatal(err)
		}
		code := c.Script(strings.NewReader("/import\n" + text))
		return code, errb.String(), c
	}
	code, errs, c := own(f)
	if code != ExitOK || strings.Contains(errs, "no value") {
		t.Errorf("control: the box's own export: %d %q", code, errs)
	}
	c.Close()

	g, _ := setup(t)
	code, errs, c2 := own(g)
	if code != ExitOK {
		t.Fatalf("import: %d %s", code, errs)
	}
	if !strings.Contains(errs, "notice: /test/tunnel peer-key tun0 has no value for this secret") ||
		!strings.Contains(errs, "1 secrets have no value on this box") || strings.Contains(errs, "cli-restore-probe") {
		t.Errorf("the import's notice:\n%s", errs)
	}
	c2.keep = true
	c2.Close()
}
