package recon_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

type slowAlerter struct {
	name  string
	delay time.Duration
}

func (s *slowAlerter) Name() string                                      { return s.name }
func (*slowAlerter) DependsOn() []string                                 { return nil }
func (*slowAlerter) Desired(*schema.Effective) (recon.State, error)      { return struct{}{}, nil }
func (*slowAlerter) Actual(context.Context) (recon.State, error)         { return struct{}{}, nil }
func (*slowAlerter) Plan(recon.State, recon.State) []recon.Op            { return nil }
func (*slowAlerter) Check(context.Context, []recon.Op) error             { return nil }
func (*slowAlerter) Apply(context.Context, []recon.Op) error             { return nil }
func (*slowAlerter) Verify(context.Context, recon.State) []recon.Drift   { return nil }
func (s *slowAlerter) Alerts(context.Context, recon.State) []recon.Alert { time.Sleep(s.delay); return nil }

// A subsystem that takes longer than the limit to report its alarms is itself an alarm; one that is
// quick is not (the control).
func TestSlowAlertsAreAnAlarm(t *testing.T) {
	g, err := recon.NewGraph(&slowAlerter{name: "slow", delay: 60 * time.Millisecond}, &slowAlerter{name: "quick"})
	if err != nil {
		t.Fatal(err)
	}
	got := g.AlertsWithin(context.Background(), recon.States{}, 30*time.Millisecond)
	if len(got) != 1 || got[0].Kind != "health-slow:slow" || got[0].Severity != "warning" || !strings.Contains(got[0].Detail, "slow took") {
		t.Errorf("alerts: %+v", got)
	}
	if got := g.AlertsWithin(context.Background(), recon.States{}, time.Second); len(got) != 0 {
		t.Errorf("control: within the limit: %+v", got)
	}
}
