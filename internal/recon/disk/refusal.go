package disk

import (
	"errors"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// coded keeps the code in front of the text of a refusal, for the daemon's logs and tests, while
// errors.As still finds the recon refusal inside it, which is what the API answers with. A problem
// that is the refusal's own form (a schema.Problem) is found too.
type coded struct {
	code string
	err  error
	prob *schema.Problem
}

func (e *coded) Error() string {
	if e.prob != nil {
		return e.prob.Error()
	}
	return e.code + ": " + e.err.Error()
}

func (e *coded) Unwrap() []error {
	if e.prob != nil {
		return []error{e.prob, e.err}
	}
	return []error{e.err}
}

// badArg refuses for an argument the caller sent (400, naming the argument).
func badArg(arg, code, format string, a ...any) error {
	return &coded{code: code, err: recon.BadArg(arg, code, format, a...)}
}

// refused refuses for the state of the box (409).
func refused(code, format string, a ...any) error {
	return &coded{code: code, err: recon.Refused(code, format, a...)}
}

// unavailable refuses because what the action needs is not there (503).
func unavailable(code, format string, a ...any) error {
	return &coded{code: code, err: recon.Unavailable(code, format, a...)}
}

// retag names another argument in a refusal of an argument, for a check shared by two of them.
func retag(err error, arg string) error {
	var ae *recon.ArgError
	var c *coded
	if errors.As(err, &ae) && errors.As(err, &c) {
		return &coded{code: c.code, err: recon.BadArg(arg, ae.Code, "%s", ae.Msg)}
	}
	return err
}

func asArg(p *schema.Problem, arg string) error {
	return &coded{code: p.Code, err: recon.BadArg(arg, p.Code, "%s", p.Message), prob: p}
}

func asRefused(p *schema.Problem) error {
	return &coded{code: p.Code, err: recon.Refused(p.Code, "%s", p.Message), prob: p}
}
