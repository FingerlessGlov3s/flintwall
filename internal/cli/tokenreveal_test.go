package cli

import (
	"bytes"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

// A new API token's secret is shown once, to the session that made it, in a plain session as in --json
// (MCP-8: a plain `add` printed nothing and the secret was lost). Expected results come from the token's own
// shape (ParseToken) and from reading the box back, not from what the CLI says.
const tokenAdd = `/system/user/api-token add name=t1 user=bob scope=/:read allowed-from=192.0.2.0/24`

const userAdd = `/system/user add name=bob group=full allowed-address=192.0.2.0/24`

// tokenIn finds a whole token in the text, by the shape of a token.
func tokenIn(text string) string {
	for _, w := range strings.Fields(text) {
		if _, _, ok := system.ParseToken(w); ok {
			return w
		}
	}
	return ""
}

func secretOf(tok string) string { return strings.SplitN(tok, "_", 3)[2] }

func TestPlainAddShowsTheTokenSecretOnceAtATerminal(t *testing.T) {
	f := newFixture(t)
	ts := f.termSession(f.sock)
	ts.run(userAdd)
	out, err := ts.run(tokenAdd)
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenIn(out)
	if tok == "" {
		t.Fatalf("no token in the reply: %q", out)
	}
	if !strings.Contains(out, "can't be shown again") || !strings.Contains(out, "token: "+tok) {
		t.Errorf("the note or the token line is missing: %q", out)
	}
	// Never again: not on a later show, in either mode, nor in history.
	for _, line := range []string{`/system/user/api-token print`, `/system/user/api-token print show-secrets`, `/system/user/api-token get t1 secret`, `/system/user/api-token get t1 secret json`} {
		later, _ := ts.run(line)
		if strings.Contains(later+ts.errb.String(), secretOf(tok)) {
			t.Errorf("%s shows the secret again: %q", line, later)
		}
	}
	if strings.Contains(strings.Join(ts.history, "\n"), secretOf(tok)) {
		t.Errorf("the secret is in history")
	}
	// Control: a second token differs, so what was shown is this token's own.
	out2, _ := ts.run(strings.Replace(tokenAdd, "name=t1", "name=t2", 1))
	if tok2 := tokenIn(out2); tok2 == "" || tok2 == tok {
		t.Errorf("a second token: %q vs %q", tok2, tok)
	}
}

func TestPlainAddWithoutATerminalPutsOnlyTheTokenOnStdout(t *testing.T) {
	f := newFixture(t)
	s := f.scriptSession(f.sock)
	s.run(userAdd)
	out, err := s.run(tokenAdd)
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenIn(out)
	if tok == "" || strings.TrimSpace(out) != "token: "+tok {
		t.Fatalf("stdout is not just the token line: %q", out)
	}
	if !strings.Contains(s.errb.String(), "can't be shown again") || strings.Contains(s.errb.String(), secretOf(tok)) {
		t.Errorf("stderr should carry the note and not the secret: %q", s.errb.String())
	}
	later, _ := s.run(`/system/user/api-token print show-secrets`)
	if strings.Contains(later, secretOf(tok)) {
		t.Errorf("a later print shows the secret: %q", later)
	}
}

// A token row given a new secret with set secret=auto, as a restored token's notice says to do, shows it once in
// a plain session and in --json (in --json a set wrote nothing, so the secret was lost; found by OS test 81).
// The new token is the row's own: its id is the row's, and it differs from the first. Control: a set that
// generates nothing writes nothing in --json.
func TestSetSecretAutoShowsTheNewTokenOnce(t *testing.T) {
	f := newFixture(t)
	s0 := f.session()
	s0.ok(userAdd)
	s0.ok("/commit message=bob")
	for _, js := range []bool{false, true} {
		var out, errb bytes.Buffer
		c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), JSON: js, Via: "ssh", Source: "192.0.2.10"})
		if err != nil {
			t.Fatal(err)
		}
		name := map[bool]string{false: "p1", true: "j1"}[js]
		if err := c.Run(strings.Replace(tokenAdd, "name=t1", "name="+name, 1)); err != nil {
			t.Fatal(err)
		}
		first := tokenIn(strings.NewReplacer(`"`, " ", ",", " ").Replace(out.String()))
		if err := c.Run("/commit message=token"); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := c.Run(`/system/user/api-token set ` + name + ` secret=auto`); err != nil {
			t.Fatalf("json %v: %v", js, err)
		}
		tok := tokenIn(strings.NewReplacer(`"`, " ", ",", " ").Replace(out.String()))
		if tok == "" || tok == first || strings.SplitN(tok, "_", 3)[1] != strings.SplitN(first, "_", 3)[1] {
			t.Errorf("json %v: the new token after set secret=auto: %q (first %q)", js, out.String(), first)
		}
		out.Reset()
		if err := c.Run(`/system/user/api-token set ` + name + ` comment=x`); err != nil || (js && strings.Contains(out.String(), "revealed")) {
			t.Errorf("json %v: control: a plain set wrote %q %v", js, out.String(), err)
		}
		c.Close()
	}
}

// Controls: a row with no generated value prints nothing, and --json still writes the whole reply.
func TestAddOfARowWithNoGeneratedValueShowsNothingAndJSONStillDoes(t *testing.T) {
	f := newFixture(t)
	ts := f.termSession(f.sock)
	ts.run(userAdd)
	if out, err := ts.run(`/system/user add name=carol group=full allowed-address=192.0.2.0/24`); err != nil || strings.TrimSpace(out) != "" {
		t.Errorf("a user add printed %q %v", out, err)
	}
	var out, errb bytes.Buffer
	c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), JSON: true, Via: "ssh", Source: "2001:db8::10"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Run(userAdd); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := c.Run(tokenAdd); err != nil {
		t.Fatal(err)
	}
	if tokenIn(strings.NewReplacer(`"`, " ", ",", " ").Replace(out.String())) == "" {
		t.Errorf("--json lost the token: %q", out.String())
	}
	if strings.Contains(out.String(), "can't be shown again") {
		t.Errorf("--json output carries the plain note: %q", out.String())
	}
}
