package main

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
)

// A-5429, lab 9 finding 3: the pass the certificate worker asks for (a certificate issued for a new name,
// which the web service then reloads) is marked as following a change of the box's own, so the engine
// logs what it writes at info. The control: the context the worker runs under carries no mark of its own.
func TestTheCertificateWorkersPassFollowsItsOwnChange(t *testing.T) {
	ctx := context.Background()
	var got, cause string
	pass := certPass(ctx, func(c context.Context, why string) (*commit.ReconcileResult, error) {
		got, cause = recon.FollowsFrom(c), why
		return nil, nil
	})
	if recon.FollowsFrom(ctx) != "" {
		t.Fatal("the control: the worker's own context is already marked")
	}
	pass("certificate management issued")
	if got != certFollows || cause != "certificate management issued" {
		t.Errorf("the worker's pass: follows %q, cause %q", got, cause)
	}
}
