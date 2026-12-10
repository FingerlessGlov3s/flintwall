package tool

import "testing"

// A probe a router refused and the timeout ping gives it up with are one probe, in either order. Control: a probe
// that only timed out stays a timeout, and the probes around it are untouched.
func TestPingShowsAProbeOnce(t *testing.T) {
	const err = "From 192.0.2.1 icmp_seq=2 Destination Net Unreachable\n"
	for name, out := range map[string]string{
		"error then timeout": "64 bytes from 203.0.113.9: icmp_seq=1 ttl=64 time=0.5 ms\n" + err + "no answer yet for icmp_seq=2\n",
		"timeout then error": "64 bytes from 203.0.113.9: icmp_seq=1 ttl=64 time=0.5 ms\nno answer yet for icmp_seq=2\n" + err,
		"ipv6":               "64 bytes from 2001:db8::9: icmp_seq=1 ttl=64 time=0.5 ms\nFrom 2001:db8::1 icmp_seq=2 Destination unreachable: No route\nno answer yet for icmp_seq=2\n",
	} {
		lines, _, _ := parsePing(out)
		if len(lines) != 2 || lines[1]["seq"] != 2 || lines[1]["error-type"] == nil || lines[1]["status"] == "timeout" {
			t.Errorf("%s: %v", name, lines)
		}
	}
	lines, _, _ := parsePing("64 bytes from 203.0.113.9: icmp_seq=1 ttl=64 time=0.5 ms\nno answer yet for icmp_seq=2\nno answer yet for icmp_seq=3\n")
	if len(lines) != 3 || lines[1]["status"] != "timeout" || lines[2]["status"] != "timeout" {
		t.Errorf("control: %v", lines)
	}
}
