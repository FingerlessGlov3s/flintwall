package cli

import (
	"bytes"
	"strings"
	"testing"
)

// A-5733 (MCP-20): the CLI makes and reads the JSON export under a passphrase, so a full restore exists
// from the CLI. The passphrase is kept out of history, asked for with no echo at a terminal (twice for a
// new one), and read from the next line of stdin without one. A wrong passphrase stages nothing; the right
// one brings the secret back. Controls: the plain JSON export holds no secrets block; the same import with
// the right passphrase stages and applies; passphrase= with another form is refused.
func TestExportAndImportJSONUnderAPassphrase(t *testing.T) {
	const key = "cli-sealed-probe-key-0042"
	const pass = "sealed-export-pass-0042"
	f, s := setup(t)
	s.ok("/test/tunnel set tun0 peer-key=" + key)
	s.ok("/commit message=key")

	if plain := s.ok("/export json"); strings.Contains(plain, `"secrets"`) {
		t.Fatalf("control: the plain JSON export holds a secrets block")
	}
	doc := s.ok("/export json passphrase=" + pass)
	if !strings.Contains(doc, `"secrets"`) || strings.Contains(doc, key) {
		t.Fatalf("the sealed export: secrets block %v, key in the clear %v", strings.Contains(doc, `"secrets"`), strings.Contains(doc, key))
	}
	// What history keeps of the lines, by this box's schema: the passphrase is replaced, the rest kept.
	for _, line := range []string{"/export json passphrase=" + pass, "/import passphrase=" + pass} {
		if h := s.scrub(line); strings.Contains(h, pass) || !strings.Contains(h, "passphrase=(secret)") {
			t.Errorf("history keeps %q", h)
		}
	}
	for _, bad := range []string{"/export passphrase=" + pass, "/export json show-secrets passphrase=" + pass, "/export json candidate passphrase=" + pass} {
		if code, msg := s.code(bad); code == ExitOK || !strings.Contains(msg, "passphrase= goes with json alone") {
			t.Errorf("%s: %d %q", strings.Replace(bad, pass, "...", 1), code, msg)
		}
	}
	_ = f

	// A fresh box. A wrong passphrase is refused by the box and stages nothing.
	g := newFixture(t)
	run := func(script string) (int, string, string, *CLI) {
		var out, errb bytes.Buffer
		c, err := New(Options{Socket: g.sock, Stdout: &out, Stderr: &errb, Via: "ssh"})
		if err != nil {
			t.Fatal(err)
		}
		code := c.Script(strings.NewReader(script))
		return code, out.String(), errb.String(), c
	}
	code, _, errs, c := run("/import passphrase=wrong-passphrase-0001\n" + doc + "\n.\n")
	if code == ExitOK || !strings.Contains(errs, "E-PASSPHRASE") {
		t.Errorf("a wrong passphrase: %d %q", code, errs)
	}
	var out bytes.Buffer
	c.out = &out
	if err := c.Run("/diff"); err != nil || strings.Contains(out.String(), "tun0") {
		t.Errorf("a wrong passphrase staged something: %v %q", err, out.String())
	}
	c.Close()
	if strings.Contains(errs, "wrong-passphrase-0001") {
		t.Error("the refusal quotes the passphrase")
	}

	// The right one, from the line after the dot, as a script gives it: staged with no missing secret, applied.
	code, _, errs, c = run("/import\n" + doc + "\n.\n" + pass + "\n/commit message=restore\n")
	if code != ExitOK {
		t.Fatalf("the right passphrase: %d %s", code, errs)
	}
	if strings.Contains(errs, "has no value") || strings.Contains(errs, pass) {
		t.Errorf("the import's notices: %q", errs)
	}
	c.Close()
	gs := g.session()
	if back := gs.ok("/export show-secrets"); !strings.Contains(back, key) {
		t.Errorf("the key did not come back:\n%s", back)
	}

	// A text export takes no passphrase, and a JSON export takes no mode.
	if code, _, errs, _ := run("/import passphrase=" + pass + "\n" + s.ok("/export") + "\n.\n"); code == ExitOK || !strings.Contains(errs, "passphrase= goes with a JSON export") {
		t.Errorf("a text export with a passphrase: %d %q", code, errs)
	}
	if code, _, errs, _ := run("/import mode=merge\n" + doc + "\n.\n" + pass + "\n"); code == ExitOK || !strings.Contains(errs, "takes no mode") {
		t.Errorf("a JSON export with a mode: %d %q", code, errs)
	}
}

// At a terminal the passphrase is asked for with no echo: twice for an export, the two must match, and once
// for an import. Control: a passphrase given on the line asks nothing (a terminal with no keys fails a read).
func TestSealedExportAsksForThePassphraseWithNoEcho(t *testing.T) {
	const pass = "typed-at-a-terminal-0042"
	f, s := setup(t)
	s.ok("/test/tunnel set tun0 peer-key=terminal-probe-key-0042")
	s.ok("/commit message=key")
	term := func(keys string) (*CLI, *bytes.Buffer, *bytes.Buffer) {
		tm, echo := fakeTerminal(keys)
		var out, errb bytes.Buffer
		c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Term: tm, Via: "ssh"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		c.out = &out
		return c, &out, echo
	}
	c, out, echo := term(pass + "\r" + pass + "\r")
	if err := c.Run("/export json passphrase="); err != nil {
		t.Fatalf("asked twice: %v", err)
	}
	if !strings.Contains(out.String(), `"secrets"`) {
		t.Errorf("no sealed export after the asked passphrase: %.200s", out.String())
	}
	if strings.Contains(echo.String(), pass) {
		t.Errorf("the passphrase was echoed: %q", echo.String())
	}
	c, _, _ = term("one-passphrase-0001\rtwo-passphrase-0002\r")
	if err := c.Run("/export json passphrase"); err == nil {
		t.Error("two different passphrases were accepted")
	}
	c, out, _ = term("")
	if err := c.Run("/export json passphrase=" + pass); err != nil || !strings.Contains(out.String(), `"secrets"`) {
		t.Errorf("control: given on the line: %v", err)
	}
}
