package main

import (
	"context"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
)

// certFollows is what the log names for a pass the certificate worker asks for.
const certFollows = "what the certificate worker issued or opened"

// certPass is the pass the certificate worker asks for once it has issued or renewed a certificate, made
// the box CA, or opened or closed an http-01 challenge: what the pass writes, such as the web service
// reloading the certificate that follows a new name, is the box following a change of its own, logged
// at info and not as drift put back (A-5429, lab 9 finding 3).
func certPass(ctx context.Context, reconcile func(context.Context, string) (*commit.ReconcileResult, error)) func(string) {
	return func(cause string) {
		reconcile(recon.WithFollows(ctx, certFollows), cause)
	}
}
