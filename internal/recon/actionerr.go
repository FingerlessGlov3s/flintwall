package recon

import (
	"errors"
	"fmt"
)

// An action's refusal says whose fault it is, so the API can answer with the right status and tie
// it to the argument (A-3474). A plain error from an action is a fault of the box and answers 500.

// ArgError is a refusal because an argument the caller sent is wrong: 400, with the argument named.
type ArgError struct{ Arg, Code, Msg string }

func (e *ArgError) Error() string { return e.Msg }

// StateError is a refusal because of the state of the box or the row: the caller could make it
// succeed by changing the box first. 409.
type StateError struct{ Code, Msg string }

func (e *StateError) Error() string { return e.Msg }

// UnavailableError is a refusal because what the action needs is not running, and would work once it
// is. 503.
type UnavailableError struct{ Code, Msg string }

func (e *UnavailableError) Error() string { return e.Msg }

// BusyError is a refusal because the caller is over its own share of something the box shares: try
// again in a moment. 429.
type BusyError struct{ Code, Msg string }

func (e *BusyError) Error() string { return e.Msg }

// Busy refuses an action or a view because the caller has too many of it running.
func Busy(code, format string, a ...any) error {
	return &BusyError{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// BadArg refuses an action for an argument the caller sent.
func BadArg(arg, code, format string, a ...any) error {
	return &ArgError{Arg: arg, Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Refused refuses an action because of the state of the box or the row.
func Refused(code, format string, a ...any) error {
	return &StateError{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Unavailable refuses an action because what it needs is not running.
func Unavailable(code, format string, a ...any) error {
	return &UnavailableError{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// IsActionRefusal reports whether err is one of the three.
func IsActionRefusal(err error) bool {
	var a *ArgError
	var s *StateError
	var u *UnavailableError
	var b *BusyError
	return errors.As(err, &a) || errors.As(err, &s) || errors.As(err, &u) || errors.As(err, &b)
}
