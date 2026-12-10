package update

import "flintwall.org/flintwall/internal/recon"

// coded keeps the code in front of the text of a refusal for the daemon's own logs and tests, while
// errors.As still finds the recon refusal inside it, which is what the API answers with.
type coded struct {
	code string
	err  error
}

func (e *coded) Error() string { return e.code + ": " + e.err.Error() }
func (e *coded) Unwrap() error { return e.err }

// badArg refuses for an argument the caller sent (400, naming the argument).
func badArg(arg, code, format string, a ...any) error {
	return &coded{code, recon.BadArg(arg, code, format, a...)}
}

// refused refuses for the state of the box or the row (409).
func refused(code, format string, a ...any) error {
	return &coded{code, recon.Refused(code, format, a...)}
}

// unavailable refuses because what the action needs is not running (503).
func unavailable(code, format string, a ...any) error {
	return &coded{code, recon.Unavailable(code, format, a...)}
}
