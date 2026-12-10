package cli

import (
	"bufio"
	"net/http"
	"strings"
	"testing"
)

// problem is the box's refusal of an own-row action, as the box words it.
func problem(status int, code, msg string) Response {
	return Response{Status: status, Body: []byte(`{"problems":[{"code":"` + code + `","message":"` + msg + `"}]}`)}
}

// account is one kind of user, answered by the rules the box holds (A-2260, A-2370) written again here: a user
// with a password gives it; one with none but a second factor gives a code; one with neither gives nothing.
type account struct {
	name         string
	password     string // "" for none
	code         string // "" for no second factor
	wantPrompts  []string
	typed        string
	wantAccepted bool
}

func (a account) box(body map[string]any) Response {
	pw, _ := body["current-password"].(string)
	code, _ := body["current-code"].(string)
	switch {
	case a.password != "":
		if pw == "" {
			return problem(http.StatusBadRequest, "E-USER-8", "give your current password with this: current-password")
		}
		if pw != a.password {
			return problem(http.StatusForbidden, "E-USER-8", "the current password was not accepted")
		}
	case a.code != "":
		if code == "" {
			return problem(http.StatusBadRequest, "E-USER-9", "give a current code from your authenticator app with this: current-code")
		}
		if code != a.code {
			return problem(http.StatusForbidden, "E-USER-9", "the current code was not accepted")
		}
	}
	return Response{Status: http.StatusOK, Body: []byte(`{}`)}
}

// CLI-KEYONLY-1: the action is sent first and the CLI asks only for what the box says is wanted, with no echo.
// The four kinds of user are each run with the right answer (the control) and a wrong one. A user who is wanted
// nothing is never prompted, which a terminal with nothing typed on it shows by failing the read.
func TestCredentialsAreAskedOnlyWhenTheBoxWantsThem(t *testing.T) {
	for _, a := range []account{
		{name: "password", password: "pw-1", typed: "pw-1\r", wantPrompts: []string{"current-password"}},
		{name: "key-only, no second factor", typed: "", wantPrompts: nil},
		{name: "key-only, second factor", code: "123456", typed: "123456\r", wantPrompts: []string{"current-code"}},
		{name: "password and second factor", password: "pw-1", code: "123456", typed: "pw-1\r", wantPrompts: []string{"current-password"}},
	} {
		t.Run(a.name, func(t *testing.T) {
			term, out := fakeTerminal(a.typed)
			c := &CLI{o: Options{Term: term}}
			body := map[string]any{}
			sent := 0
			send := func() (Response, error) { sent++; return a.box(body), nil }
			r, _ := send()
			r, err := c.askAndRetry(r, body, send)
			if err != nil || !r.OK() {
				t.Fatalf("control: the right answer: status %d, %v", r.Status, err)
			}
			if want := 1 + len(a.wantPrompts); sent != want {
				t.Errorf("sent %d times, want %d", sent, want)
			}
			for _, k := range []string{"current-password", "current-code"} {
				_, got := body[k]
				if want := len(a.wantPrompts) == 1 && a.wantPrompts[0] == k; got != want {
					t.Errorf("%s in the request: %v, want %v", k, got, want)
				}
			}
			if strings.Contains(out.String(), "pw-1") || strings.Contains(out.String(), "123456") {
				t.Error("an answer was echoed")
			}
			if len(a.wantPrompts) == 1 && !strings.Contains(out.String(), a.wantPrompts[0]) {
				t.Errorf("the prompt does not name %s: %q", a.wantPrompts[0], out.String())
			}
			if len(a.wantPrompts) == 0 && out.Len() != 0 {
				t.Errorf("a user the box wants nothing of was prompted: %q", out.String())
			}
		})
	}
	// A wrong answer is the box's refusal, and is not asked for again.
	term, _ := fakeTerminal("wrong\rwrong\r")
	c := &CLI{o: Options{Term: term}}
	a := account{password: "pw-1"}
	body := map[string]any{}
	send := func() (Response, error) { return a.box(body), nil }
	r, _ := send()
	if r, _ = c.askAndRetry(r, body, send); r.OK() || r.Status != http.StatusForbidden {
		t.Errorf("a wrong password: status %d", r.Status)
	}
	// Blank is refused when asked (no terminal: stdin's empty line).
	c = &CLI{in: bufio.NewReader(strings.NewReader("\n"))}
	body = map[string]any{}
	r = problem(http.StatusBadRequest, "E-USER-8", "give your current password with this: current-password")
	if _, err := c.askAndRetry(r, body, send); err == nil {
		t.Error("a blank password was taken")
	}
}

// wantedCredential: other refusals, a wrong answer, and an answer already on the line do not ask.
func TestWantedCredentialIgnoresOtherRefusals(t *testing.T) {
	missingCode := problem(400, "E-USER-9", "give a current code from your authenticator app with this: current-code")
	missingPw := problem(400, "E-USER-8", "give your current password with this: current-password")
	if wantedCredential(missingCode, map[string]any{}) != "current-code" || wantedCredential(missingPw, map[string]any{}) != "current-password" {
		t.Error("control: a refusal that asks was not recognised")
	}
	for _, r := range []Response{problem(403, "E-USER-9", "the current code was not accepted"), problem(403, "E-USER-8", "the current password was not accepted"),
		problem(403, "E-USER-7", "an API token can't change how a user logs in"), {Status: 200}} {
		if wantedCredential(r, map[string]any{}) != "" {
			t.Errorf("asked on %s", r.Body)
		}
	}
	if wantedCredential(missingCode, map[string]any{"current-code": "1"}) != "" || wantedCredential(missingPw, map[string]any{"current-password": "x"}) != "" {
		t.Error("asked again for what was given")
	}
}

// A-2370: the code and the password are kept out of history, as the schema's own words.
func TestCurrentCodeIsKeptOutOfHistory(t *testing.T) {
	c := newFixture(t).session().CLI
	if !c.s.secrets["current-code"] || !c.s.secrets["current-password"] {
		t.Error("a current credential is not among the words kept out of history")
	}
	if got := c.scrub("/system/user action disable-totp alice current-code=123456 x=y"); strings.Contains(got, "123456") || !strings.Contains(got, "x=y") {
		t.Errorf("history keeps the code or loses a plain word: %q", got)
	}
}
