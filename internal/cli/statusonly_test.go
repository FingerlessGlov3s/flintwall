package cli

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// resourceStandIn is /system/resource's shape: a singleton with status and nothing to set.
var resourceStandIn = schema.Object{Path: "/test/resource", Title: "Resources", Kind: schema.Singleton, Help: "A stand-in.",
	Status: []schema.StatusField{{Name: "version", Type: schema.String(64), Help: "The version."}, {Name: "uptime", Type: schema.Timespan("s"), Help: "Up."}}}

// resourceSource answers the stand-in's status.
type resourceSource struct{}

func (resourceSource) Name() string                                      { return "resource" }
func (resourceSource) DependsOn() []string                               { return nil }
func (resourceSource) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (resourceSource) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (resourceSource) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (resourceSource) Check(context.Context, []recon.Op) error           { return nil }
func (resourceSource) Apply(context.Context, []recon.Op) error           { return nil }
func (resourceSource) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (resourceSource) StatusPaths() []string                             { return []string{resourceStandIn.Path} }
func (resourceSource) Status(context.Context, schema.EffRow) (map[string]any, error) {
	return map[string]any{"version": "9.8.7", "uptime": 3600}, nil
}

// /system/resource print printed an empty row (#, 0), its values only under print status. A
// singleton with only status prints its status. The control is print status, which printed it before, and its
// output is the same.
func TestAStatusOnlySingletonPrintsItsStatus(t *testing.T) {
	f := newFixtureWith(t, testbox.With{Objects: []*schema.Object{&resourceStandIn}, Subsystems: []recon.Subsystem{resourceSource{}}})
	s := f.session()
	plain := s.ok("/test/resource print")
	if !strings.Contains(plain, "9.8.7") {
		t.Errorf("print: %q, want the version", plain)
	}
	if st := s.ok("/test/resource print status"); st != plain {
		t.Errorf("print and print status differ:\n%s\n%s", plain, st)
	}
}
