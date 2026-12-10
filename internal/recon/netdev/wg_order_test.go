package netdev

import (
	"context"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// qosStub stands in for the QoS subsystem, as the graph sees it: named qos, after links only.
type qosStub struct{}

func (qosStub) Name() string                                      { return "qos" }
func (qosStub) DependsOn() []string                               { return []string{"links"} }
func (qosStub) Desired(*schema.Effective) (recon.State, error)    { return nil, nil }
func (qosStub) Actual(context.Context) (recon.State, error)       { return nil, nil }
func (qosStub) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (qosStub) Check(context.Context, []recon.Op) error           { return nil }
func (qosStub) Apply(context.Context, []recon.Op) error           { return nil }
func (qosStub) Verify(context.Context, recon.State) []recon.Drift { return nil }

// A shaper on a WireGuard tunnel goes on an interface the wireguard subsystem makes, so that runs
// first: with qos first (its name sorts ahead), the shaper's commit found no wg0, and the check
// after the apply reverted the commit (scaling round 2, part C). The control is the order the
// graph gives without Before, qos first, which this test would fail on.
func TestTunnelIsMadeBeforeItsShaper(t *testing.T) {
	g, err := recon.NewGraph(linkPass{&Links{}}, &WireGuard{}, qosStub{})
	if err != nil {
		t.Fatal(err)
	}
	o := g.Order()
	w, q := slices.Index(o, "wireguard"), slices.Index(o, "qos")
	if w < 0 || q < 0 || w > q {
		t.Fatalf("order %v: wireguard must come before qos", o)
	}
	g2, err := recon.NewGraph(linkPass{&Links{}}, wgNoBefore{&WireGuard{}}, qosStub{})
	if err != nil {
		t.Fatal(err)
	}
	if o2 := g2.Order(); slices.Index(o2, "qos") > slices.Index(o2, "wireguard") {
		t.Fatalf("control: without Before the graph put qos second (%v), so this test can't tell", o2)
	}
}

// wgNoBefore is the tunnel subsystem with its Before hidden, for the control.
type wgNoBefore struct{ w *WireGuard }

func (x wgNoBefore) Name() string                                      { return x.w.Name() }
func (x wgNoBefore) DependsOn() []string                               { return x.w.DependsOn() }
func (x wgNoBefore) Desired(e *schema.Effective) (recon.State, error)  { return nil, nil }
func (x wgNoBefore) Actual(context.Context) (recon.State, error)       { return nil, nil }
func (x wgNoBefore) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (x wgNoBefore) Check(context.Context, []recon.Op) error           { return nil }
func (x wgNoBefore) Apply(context.Context, []recon.Op) error           { return nil }
func (x wgNoBefore) Verify(context.Context, recon.State) []recon.Drift { return nil }
