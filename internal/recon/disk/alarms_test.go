package disk

import (
	"context"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/recon"
)

// Every kind this subsystem raises is in the alarm list. The drive kinds are built with a helper, so
// the source scan can't see them; this reads them from the alerts the other tests provoke.
func TestEveryKindIsInTheAlarmList(t *testing.T) {
	for _, k := range smartKinds {
		if _, ok := alarm.Lookup(k + ":SER"); !ok {
			t.Errorf("%s is not in the alarm list", k)
		}
	}
	for _, k := range []string{"disk-pool:zroot", "disk-zpool-unreadable", "disk-smart-unreadable", "disk-busy", "disk-missing:SER"} {
		if _, ok := alarm.Lookup(k); !ok {
			t.Errorf("%s is not in the alarm list", k)
		}
	}
	// And every alert the readings raise: each is a registered kind, with a severity.
	r := parse(t, fixture(t, "qemu-nvme.json"))
	s := withReadings(r)
	m := fixture(t, "qemu-nvme.json")
	set(m, "nvme_smart_health_information_log.critical_warning", 5)
	set(m, "temperature.current", 90)
	set(m, "nvme_smart_health_information_log.percentage_used", 95)
	s = withReadings(parse(t, m))
	got := s.Alerts(context.Background(), defaults())
	if len(got) == 0 {
		t.Fatal("no alerts to check")
	}
	for _, a := range got {
		if _, ok := alarm.Lookup(a.Kind); !ok {
			t.Errorf("%s is raised and not in the alarm list", a.Kind)
		}
	}
}

// A pool that is faulted or suspended is critical, any other fault an error (the control).
func TestPoolSeverity(t *testing.T) {
	for state, want := range map[string]string{"SUSPENDED": "critical", "FAULTED": "critical", "DEGRADED": "error", "UNAVAIL": "error"} {
		s := withReadings()
		s.o.Exec = func(context.Context, string, ...string) ([]byte, error) {
			return []byte(`{"pools":{"zroot":{"name":"zroot","state":"` + state + `","vdevs":{}}}}`), nil
		}
		var got *recon.Alert
		for _, a := range s.Alerts(context.Background(), defaults()) {
			if a.Kind == "disk-pool:zroot" {
				got = &a
			}
		}
		if got == nil || got.Severity != want || !strings.Contains(got.Detail, state) {
			t.Errorf("%s: %+v, want %s", state, got, want)
		}
	}
	s := withReadings()
	s.o.Exec = func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"pools":{"zroot":{"name":"zroot","state":"ONLINE","vdevs":{}}}}`), nil
	}
	if got := s.Alerts(context.Background(), defaults()); slices.ContainsFunc(got, func(a recon.Alert) bool { return strings.HasPrefix(a.Kind, "disk-pool") }) {
		t.Errorf("an online pool with no errors raised %+v", got)
	}
}
