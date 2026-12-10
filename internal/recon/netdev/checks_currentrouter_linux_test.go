//go:build linux

package netdev

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A-3729: a check that follows the current router has no path until a router is heard, so every probe
// fails at once, whatever its type, and none is sent: the word is never looked up as a host name. The
// control is the same spec with a real router's address, which tries (and, on a link-local address with
// no such interface, fails some other way).
func TestAFollowingCheckWithNoRouterSendsNoProbe(t *testing.T) {
	for _, typ := range []string{"icmp", "tcp", "dns", "http"} {
		for _, spec := range []CheckSpec{
			{Type: typ, Target: "current-router", SourceIface: "wan0", Port: 80, Timeout: time.Second},
			{Type: typ, Target: "2001:db8:fa::250", Gateway: "current-router", SourceIface: "wan0", Port: 80, Timeout: time.Second},
		} {
			res := runProbe(context.Background(), spec)
			if res.OK || !strings.HasPrefix(res.Err, "waiting-for-router") {
				t.Errorf("%s %+v: %+v, want a failure that says it waits for a router", typ, spec, res)
			}
		}
	}
	spec := CheckSpec{Type: "icmp", Target: "fe80::1", SourceIface: "nosuchif0", Timeout: 200 * time.Millisecond}
	if res := runProbe(context.Background(), spec); strings.HasPrefix(res.Err, "waiting-for-router") {
		t.Errorf("a real router's address was taken as waiting: %+v", res)
	}
}
