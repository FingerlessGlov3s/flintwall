//go:build linux

package netdev

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// A-4640: the interface view reads each port's speed alone, not every driver setting, and shows the same thing.
// On the real ports of the machine it runs on (a lab net VM: virtio, e1000 and e1000e), the speed read alone is the
// one readEth reads among everything else, and a port's utilisation is shown exactly when its driver gives a speed.
// It only reads. The control: a VM's e1000 says 1000 Mb/s, so at least one port must have a speed and show a
// utilisation, or the test is not checking anything; a port that doesn't exist has no speed.
func TestInterfaceViewSpeedIsTheDrivers(t *testing.T) {
	testenv.NeedRoot(t, "to ask the drivers")
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	k := &Kernel{}
	k.rates = newSampler(k)
	rows := k.interfaceView(links)
	byName := map[string]map[string]any{}
	for _, r := range rows {
		byName[r["name"].(string)] = r
	}
	withSpeed, ports := 0, 0
	for n, l := range links {
		if l.Kind != "ethernet" {
			continue
		}
		ports++
		e, err := readEth(n)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if got := linkSpeed(n); got != e.SpeedMbps {
			t.Errorf("%s: the speed read alone is %d Mb/s, readEth says %d", n, got, e.SpeedMbps)
		}
		u, _ := byName[n]["utilisation"].(string)
		if e.SpeedMbps > 0 {
			withSpeed++
			if !strings.HasPrefix(u, "rx ") || !strings.Contains(u, "%, tx ") {
				t.Errorf("%s: %d Mb/s, but the view's utilisation is %q", n, e.SpeedMbps, u)
			}
		} else if u != "" {
			t.Errorf("%s: no speed, but the view's utilisation is %q", n, u)
		}
		t.Logf("%s: %d Mb/s, utilisation %q", n, e.SpeedMbps, u)
	}
	if ports > 0 && withSpeed == 0 {
		testenv.Hardware(t, "a network card whose driver reports a link speed (a virtio port does not; a lab net VM has an e1000)")
	}
	if ports == 0 || withSpeed == 0 {
		t.Fatalf("%d Ethernet ports, %d with a speed: nothing here checks the speed (a lab net VM has an e1000)", ports, withSpeed)
	}
	if s := linkSpeed("fw-no-such0"); s != 0 {
		t.Errorf("a port that doesn't exist has speed %d", s)
	}
}
