package cli

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ErrSecondFactor is a login that needs a verification code it couldn't give.
var ErrSecondFactor = errors.New("this login needs a verification code")

// secondFactor asks for the session's TOTP code, or, for a user with totp-required who hasn't
// enrolled, enrols them (A-502). The core holds the session to nothing else until it's done, so
// this only saves a confusing refusal on the first command. A command or a script has no
// terminal to ask on, so it's refused: a key is the way to log in for those.
func (c *CLI) secondFactor(kind string) error {
	if c.o.Term == nil {
		return fmt.Errorf("%w, and a command or script can't be asked for one: log in with an SSH key for those", ErrSecondFactor)
	}
	if kind == "enrol" {
		return c.enrolTOTP()
	}
	for try := 1; ; try++ {
		code, err := c.o.Term.ReadSecret("Verification code: ")
		if err != nil {
			return err
		}
		r, err := c.c.Do(http.MethodPost, "/rest/session/second-factor", map[string]any{"code": strings.TrimSpace(code)}, false)
		if err != nil {
			return err
		}
		if r.OK() {
			return nil
		}
		err = fromResponse(r)
		fmt.Fprintln(c.errw, "error:", err)
		if strings.Contains(err.Error(), "session has ended") || strings.Contains(err.Error(), "locked out") || r.Status == http.StatusUnauthorized {
			return fmt.Errorf("%w: %v", ErrSecondFactor, err)
		}
	}
}

// enrolTOTP is enrolment at login, for a user with totp-required and no enrolment.
func (c *CLI) enrolTOTP() error {
	fmt.Fprintln(c.out, "This account needs TOTP, and hasn't enrolled. Add this secret to an authenticator app:")
	base := "/rest/system/user/" + url.PathEscape(c.user) + "/action/"
	body := map[string]any{}
	r, err := c.c.Do(http.MethodPost, base+"enrol-totp", body, false)
	if err != nil {
		return err
	}
	if name := wantedCredential(r, body); name != "" { // asked only if the box wants it
		if err := c.askCredential(name, body); err != nil {
			return err
		}
		if r, err = c.c.Do(http.MethodPost, base+"enrol-totp", body, false); err != nil {
			return err
		}
	}
	if !r.OK() {
		return fromResponse(r)
	}
	var en struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
	}
	if err := r.JSON(&en); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "  secret: %s\n  URI:    %s\n", en.Secret, en.URI)
	for {
		code, err := c.o.Term.ReadSecret("Code from the app: ")
		if err != nil {
			return err
		}
		r, err := c.c.Do(http.MethodPost, base+"confirm-totp", map[string]any{"code": strings.TrimSpace(code)}, false)
		if err != nil {
			return err
		}
		if !r.OK() {
			fmt.Fprintln(c.errw, "error:", fromResponse(r))
			continue
		}
		var done struct {
			Codes []string `json:"recovery-codes"`
		}
		r.JSON(&done)
		fmt.Fprintln(c.out, "TOTP is on. Recovery codes, each good once, shown only now:")
		for _, rc := range done.Codes {
			fmt.Fprintln(c.out, "  "+rc)
		}
		return nil
	}
}
