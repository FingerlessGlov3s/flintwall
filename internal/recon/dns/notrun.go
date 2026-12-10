package dns

import (
	"context"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// NotRun stands in for the DNS subsystem in a core started without a directory for unbound
// (--dns-dir), as a test's or a lab's core may be (A-776). It changes nothing, and says so in
// /ip/dns's status, so disabled=no with no resolver is never silent: the lab's throughput run had a
// core like this, and the resolver it was meant to measure never started, with nothing to say why.
type NotRun struct {
	// Why is what the status says the core lacks, such as "this core was started without --dns-dir".
	Why string
}

// Name implements recon.Subsystem, as the subsystem it stands in for.
func (NotRun) Name() string { return "dns" }

// DependsOn implements recon.Subsystem.
func (NotRun) DependsOn() []string { return nil }

// Desired implements recon.Subsystem: nothing is ever run.
func (NotRun) Desired(*schema.Effective) (recon.State, error) { return struct{}{}, nil }

// Actual implements recon.Subsystem.
func (NotRun) Actual(context.Context) (recon.State, error) { return struct{}{}, nil }

// Plan implements recon.Subsystem.
func (NotRun) Plan(recon.State, recon.State) []recon.Op { return nil }

// Check implements recon.Subsystem.
func (NotRun) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (NotRun) Apply(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem.
func (NotRun) Verify(context.Context, recon.State) []recon.Drift { return nil }

// StatusPaths implements recon.StatusSource: the resolver's own row.
func (NotRun) StatusPaths() []string { return []string{dnss.Path} }

// Status implements recon.StatusSource.
func (n NotRun) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	c := row.Effective().Config
	if dnss.Get(&dnss.Resolver, dnss.Settings(c), "disabled").Bool() {
		return map[string]any{"state": "disabled"}, nil
	}
	return map[string]any{"state": "not run: " + n.Why + ", so unbound is never started and /ip/dns has no effect on this box"}, nil
}
