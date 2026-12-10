package cli

import (
	"bufio"
	"strings"
	"testing"
)

// SECUSER-11: set-password with its password left out asks for it with no echo, twice at a terminal
// and from the next line of stdin without one, and the answer goes in the request, not in history. The
// controls: a password given on the line is used and nothing is read; an action that is not on the
// list never asks; the two answers differing is refused.
func TestSetPasswordAsksWhenTheLineLeavesItOut(t *testing.T) {
	user := &Object{Path: "/system/user"}
	set := &Action{Name: "set-password", Args: []Field{{Name: "password", SecretText: true, Required: true}}}

	// No terminal: stdin's next line.
	c := &CLI{in: bufio.NewReader(strings.NewReader("a long pass phrase\nnext line\n")), o: Options{}}
	body := map[string]any{}
	if err := c.askActionSecrets(user, set, body); err != nil || body["password"] != "a long pass phrase" {
		t.Fatalf("no terminal: %v %v", body, err)
	}

	// A terminal: twice, no echo.
	term, out := fakeTerminal("correct horse\rcorrect horse\r")
	c = &CLI{o: Options{Term: term}}
	body = map[string]any{}
	if err := c.askActionSecrets(user, set, body); err != nil || body["password"] != "correct horse" {
		t.Fatalf("terminal: %v %v", body, err)
	}
	if strings.Contains(out.String(), "correct horse") {
		t.Errorf("the password was echoed: %q", out.String())
	}

	// Two answers that differ.
	term, _ = fakeTerminal("one\rtwo\r")
	c = &CLI{o: Options{Term: term}}
	if err := c.askActionSecrets(user, set, map[string]any{}); err == nil {
		t.Error("two different answers were accepted")
	}

	// Control: given on the line, nothing is asked (a terminal with no keys would fail the read).
	term, _ = fakeTerminal("")
	c = &CLI{o: Options{Term: term}}
	body = map[string]any{"password": "given"}
	if err := c.askActionSecrets(user, set, body); err != nil || body["password"] != "given" {
		t.Errorf("given: %v %v", body, err)
	}

	// Control: another action's argument is not asked for.
	other := &Action{Name: "confirm-totp", Args: []Field{{Name: "code"}}}
	body = map[string]any{}
	if err := c.askActionSecrets(user, other, body); err != nil || len(body) != 0 {
		t.Errorf("another action: %v %v", body, err)
	}
}

// The same through a session: with no terminal and nothing on stdin, set-password with no password is a
// usage error that names stdin (the CLI asked), where before the request went out without one. The
// control is another command of the object, which does not ask.
func TestSetPasswordIsAskedForInASession(t *testing.T) {
	f := newFixture(t)
	s := f.session()
	code, msg := s.code("/system/user action set-password alice")
	if code == ExitOK || !strings.Contains(msg, "stdin") {
		t.Errorf("set-password with no password: exit %d %q", code, msg)
	}
	if code, msg := s.code("/system/user action unlock alice"); strings.Contains(msg, "stdin") {
		t.Errorf("unlock asked for something: exit %d %q", code, msg)
	}
}

// A-2260: the current password the own-row actions ask for is asked for with no echo, once, and is kept out
// of history when it is typed on the line. Controls: the new password is still asked twice, and an ordinary
// word is kept in history.
func TestCurrentPasswordIsAskedOnceAndKeptOutOfHistory(t *testing.T) {
	user := &Object{Path: "/system/user"}
	// The current password is asked for only when the box wants it (CLI-KEYONLY-1), so nothing here asks for it up
	// front: a terminal with nothing typed on it would fail the read. The new password is still asked twice.
	for _, name := range []string{"enrol-totp", "disable-totp", "new-recovery-codes"} {
		term, _ := fakeTerminal("")
		c := &CLI{o: Options{Term: term}}
		body := map[string]any{}
		if err := c.askActionSecrets(user, &Action{Name: name, Args: []Field{{Name: "current-password"}}}, body); err != nil || len(body) != 0 {
			t.Errorf("%s asked for something up front: %v %v", name, body, err)
		}
	}
	term, _ := fakeTerminal("new pass\rnew pass\r")
	c := &CLI{o: Options{Term: term}}
	body := map[string]any{}
	set := &Action{Name: "set-password", Args: []Field{{Name: "current-password", SecretText: true}, {Name: "password", SecretText: true, Required: true}}}
	if err := c.askActionSecrets(user, set, body); err != nil || body["password"] != "new pass" || len(body) != 1 {
		t.Errorf("set-password: %v %v", body, err)
	}
	c = &CLI{s: &Schema{secrets: map[string]bool{"passphrase": true, "current-password": true}}}
	if got := c.scrub("/system/user action enrol-totp alice current-password=hunter2 x=y"); strings.Contains(got, "hunter2") || !strings.Contains(got, "x=y") {
		t.Errorf("history keeps the current password or loses a plain word: %q", got)
	}
}

// A secret-text argument is asked for because the schema marks it, not because of its name. Controls: an
// argument with the same name and no mark is not asked for; a marked one that is optional is not asked
// for either (leaving it off means leaving it out); one given on the line is used and nothing is read.
func TestSecretTextArgIsAskedForByTheMark(t *testing.T) {
	o := &Object{Path: "/system/master-key"}
	term, out := fakeTerminal("AAAA-BBBB\r")
	c := &CLI{o: Options{Term: term}}
	body := map[string]any{}
	rec := &Action{Name: "recover", Args: []Field{{Name: "recovery-key", SecretText: true, Required: true}}}
	if err := c.askActionSecrets(o, rec, body); err != nil || body["recovery-key"] != "AAAA-BBBB" {
		t.Fatalf("marked and required: %v %v", body, err)
	}
	if strings.Contains(out.String(), "AAAA-BBBB") {
		t.Errorf("the key was echoed: %q", out.String())
	}
	for name, f := range map[string]Field{
		"unmarked":          {Name: "recovery-key", Required: true},
		"optional":          {Name: "recovery-key", SecretText: true},
		"unmarked odd name": {Name: "access-phrase", Required: true},
	} {
		term, _ := fakeTerminal("")
		c := &CLI{o: Options{Term: term}}
		body := map[string]any{}
		if err := c.askActionSecrets(o, &Action{Name: "recover", Args: []Field{f}}, body); err != nil || len(body) != 0 {
			t.Errorf("%s: asked for something: %v %v", name, body, err)
		}
	}
	// A required marked argument under a name no word rule would catch is asked for.
	term, _ = fakeTerminal("opensesame\r")
	c = &CLI{o: Options{Term: term}}
	body = map[string]any{}
	odd := &Action{Name: "x", Args: []Field{{Name: "access-phrase", SecretText: true, Required: true}}}
	if err := c.askActionSecrets(o, odd, body); err != nil || body["access-phrase"] != "opensesame" {
		t.Errorf("marked under an odd name: %v %v", body, err)
	}
}

// The mark keeps the value out of history under a name no word rule catches; an unmarked argument of
// another object under an ordinary name is kept (the control).
func TestSecretTextArgIsScrubbedFromHistory(t *testing.T) {
	doc := `{"schema-version":1,"objects":[{"path":"/x/y","title":"Y","help":"h","kind":"singleton","fields":[],
	 "actions":[{"name":"go","args":[{"name":"access-phrase","secret-text":true,"type":{"kind":"string"}},{"name":"note","type":{"kind":"string"}}]}]}]}`
	s, err := ParseSchema([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	c := &CLI{s: s}
	got := c.scrub("/x/y action go access-phrase=opensesame note=plain")
	if strings.Contains(got, "opensesame") || !strings.Contains(got, "access-phrase=(secret)") || !strings.Contains(got, "note=plain") {
		t.Errorf("history: %q", got)
	}
}

// A secret typed without its name, or with a space for the =, is in no usage error and no history line.
// Controls: a mistyped word of an action that takes no secret is still quoted in the error and kept in
// history, and a name=value word of a secret action is handled as before.
func TestMistypedSecretIsNotQuoted(t *testing.T) {
	f := newFixture(t)
	s := f.session()
	for _, line := range []string{
		"/system/user action set-password alice password hunter2-xyz",
		"/system/user action set-password alice hunter2-xyz",
		"/system/user action set-password hunter2-xyz",
		"/system/user action set-password alice password= hunter2-xyz",
		"/system/user action set-password where hunter2-xyz",
	} {
		code, msg := s.code(line)
		if code == ExitOK || strings.Contains(msg, "hunter2-xyz") {
			t.Errorf("%q: exit %d, message %q", line, code, msg)
		}
	}
	code, msg := s.code("/system/user action set-password alice hunter2-xyz")
	if code == ExitOK || !strings.Contains(msg, "may hold a secret") {
		t.Errorf("the refusal does not say why nothing is shown: %d %q", code, msg)
	}
	// Control: an action with no secret argument still quotes the word.
	code, msg = s.code("/system/user action unlock alice bogusword")
	if code == ExitOK || !strings.Contains(msg, "bogusword") {
		t.Errorf("a normal mistyped word is no longer quoted: %d %q", code, msg)
	}
}

func TestMistypedSecretIsNotKeptInHistory(t *testing.T) {
	doc := `{"schema-version":1,"objects":[{"path":"/x/y","title":"Y","help":"h","kind":"collection","fields":[],
	 "actions":[{"name":"go","args":[{"name":"access-phrase","secret-text":true,"type":{"kind":"string"}}]},{"name":"plain","args":[{"name":"note","type":{"kind":"string"}}]}]}]}`
	s, err := ParseSchema([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	c := &CLI{s: s}
	for _, line := range []string{
		"/x/y action go row1 access-phrase hunter2-xyz",
		"/x/y go hunter2-xyz",
		"/x/y action go row1 access-phrase= hunter2-xyz",
	} {
		if got := c.scrub(line); strings.Contains(got, "hunter2-xyz") || !strings.HasPrefix(got, "/x/y ") {
			t.Errorf("%q kept as %q", line, got)
		}
	}
	// Controls: the keyword json and name=value words stay; a plain action's bare words stay.
	if got := c.scrub("/x/y go row1 json note=ok"); got != "/x/y go (secret) json note=ok" {
		t.Errorf("name=value or json changed: %q", got)
	}
	if got := c.scrub("/x/y plain row1 bareword"); got != "/x/y plain row1 bareword" {
		t.Errorf("a plain action's words were hidden: %q", got)
	}
	if got := c.scrub("/export candidate"); got != "/export candidate" {
		t.Errorf("a root command was hidden: %q", got)
	}
}
