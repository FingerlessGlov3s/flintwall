package recon

import "context"

// ActionProgress is how far a long action is.
type ActionProgress struct {
	Done, Total int64
	Unit, Text  string
}

type reportKey struct{}

// WithReport puts on a context the function Report calls, for a caller that follows how far a long
// action is: the job object's run does (A-3475).
func WithReport(ctx context.Context, f func(ActionProgress)) context.Context {
	return context.WithValue(ctx, reportKey{}, f)
}

// Report says how far an action is: done of total in unit (bytes, files, items; total 0 when it is not
// known), and what it is doing. It does nothing when nobody is listening, so a subsystem calls it
// wherever it loops over something measurable.
func Report(ctx context.Context, done, total int64, unit, text string) {
	if f, ok := ctx.Value(reportKey{}).(func(ActionProgress)); ok && f != nil {
		f(ActionProgress{Done: done, Total: total, Unit: unit, Text: text})
	}
}
