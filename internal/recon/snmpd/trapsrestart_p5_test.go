package snmpd

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// The alarm traps' targets come from the config, not from the last apply. A core restarted
// while snmpd ran applies nothing and must still send them; with SNMP off it sends none, to the old
// targets or any. Targets of both families; the control is that the first send before the change is real.
func TestAlarmTrapsSurviveACoreRestartAndStopWithSNMP(t *testing.T) {
	bob := row{"/system/snmp/user", map[string]any{"name": "bob", "version": "v2c", "community": ref3, "allowed-from": []string{"192.0.2.0/24"}}}
	t4 := row{"/system/snmp/trap-target", map[string]any{"address": "192.0.2.9", "user": "bob"}}
	t6 := row{"/system/snmp/trap-target", map[string]any{"address": "2001:db8:9::9", "user": "bob"}}
	on := withAgent(map[string]any{"traps": []string{"alarm"}})
	var hosts []string
	var conf []string
	mk := func() *Subsystem {
		hosts, conf = nil, nil
		return New(Options{Dir: t.TempDir(), Secrets: fakeSecrets{ref3: "community-One-1"},
			ExecEnv: func(_ context.Context, env []string, _ string, args ...string) ([]byte, error) {
				for _, a := range args {
					if strings.HasPrefix(a, "udp") {
						hosts = append(hosts, a)
					}
				}
				conf = append(conf, strings.Join(args, " "))
				return nil, nil
			}})
	}
	send := func(s *Subsystem) {
		hosts = nil
		if err := s.SendAlarm(context.Background(), AlarmEvent{Kind: "k", Severity: "error", Detail: "d", Raised: true}); err != nil {
			t.Fatal(err)
		}
	}
	s := mk()
	st, err := s.Desired(effective(t, on, bob, t4, t6))
	if err != nil {
		t.Fatal(err)
	}
	d := st.(State)
	if len(d.Model.AlarmTraps) != 2 {
		t.Fatalf("the model has %d alarm traps", len(d.Model.AlarmTraps))
	}
	// A restarted core: nothing applied, then the pass that reads the config.
	s.Verify(context.Background(), d)
	send(s)
	if len(hosts) != 2 || hosts[0] != "udp:192.0.2.9:162" || hosts[1] != "udp6:[2001:db8:9::9]:162" {
		t.Fatalf("after a core restart the traps went to %v", hosts)
	}
	// SNMP off: the next pass forgets them.
	off, _ := s.Desired(effective(t, row{"/system/snmp", map[string]any{"disabled": true}}))
	s.Verify(context.Background(), off)
	send(s)
	if len(hosts) != 0 {
		t.Errorf("with SNMP off the traps still went to %v", hosts)
	}
	// And so does an apply that turns it off, whatever the passes saw.
	s2 := mk()
	s2.Verify(context.Background(), d)
	send(s2)
	if len(hosts) != 2 {
		t.Fatalf("control: %v", hosts)
	}
	if err := s2.Apply(context.Background(), []recon.Op{{Kind: "stop", Object: "snmpd", Data: State{}}}); err != nil {
		t.Fatal(err)
	}
	send(s2)
	if len(hosts) != 0 {
		t.Errorf("after an apply with SNMP off the traps went to %v", hosts)
	}
}
