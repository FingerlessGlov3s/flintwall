package snapshot

import (
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// refusal is a refusal in two forms: the schema problem the rule is written as, and the recon refusal
// the API answers with. errors.As finds either.
type refusal struct {
	prob *schema.Problem
	err  error
}

func (e *refusal) Error() string   { return e.prob.Error() }
func (e *refusal) Unwrap() []error { return []error{e.prob, e.err} }

// badArg refuses for an argument the caller sent (400, naming the argument).
func badArg(arg, code, format string, a ...any) error {
	return recon.BadArg(arg, code, format, a...)
}
