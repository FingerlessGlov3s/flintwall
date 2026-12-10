//go:build linux

package nettest

import (
	"bytes"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/cli"
)

// A-860 on a real box: a where that matches no row is an error in a script, and the
// Ethernet name fields match. Expected results come from the kernel (ip link, ip address),
// not from what the CLI printed.
func TestWhereNoMatchOnABox(t *testing.T) {
	b := newBox(t, "fw")
	b.moveNIC("eth3", "ep0")
	b.Start()
	var out, errb bytes.Buffer
	c, err := cli.New(cli.Options{Socket: b.socket, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader("")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	run := func(line string) (string, int) {
		errb.Reset()
		out.Reset()
		err := c.Run(line)
		if err != nil {
			errb.WriteString(err.Error())
		}
		return out.String(), cli.CodeOf(err)
	}
	mustRun := func(line string) string {
		t.Helper()
		o, code := run(line)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s %s", line, code, o, errb.String())
		}
		return o
	}
	mustRun("/interface/ethernet add default-name=ep0")
	mustRun("/ip/address add address=192.0.2.1/24 interface=ep0")
	mustRun("/ipv6/address add address=2001:db8::1/64 interface=ep0")
	mustRun("/commit acknowledge=W-FW-01")

	// Name fields match the port: the kernel has it as ep0.
	if o := b.NS.Run("ip", "-o", "link", "show", "ep0"); !strings.Contains(o, "ep0") {
		t.Fatalf("the kernel has no ep0: %s", o)
	}
	for _, expr := range []string{"default-name=ep0", "name=ep0", "default-name~^ep", "name~^ep"} {
		if o := mustRun("/interface/ethernet print count-only where " + expr); strings.TrimSpace(o) != "1" {
			t.Errorf("where %s: %q", expr, o)
		}
	}
	for _, expr := range []string{"default-name=ep9", "name=ep9"} {
		if o, code := run("/interface/ethernet print where " + expr); code != cli.ExitError {
			t.Errorf("where %s: exit %d %q, want an error", expr, code, o)
		}
	}
	// A set with a where that matches nothing fails, on IPv4 and on IPv6, with the config
	// untouched; the control with a matching where works and reaches the kernel.
	for _, tc := range []struct{ miss, hit, fam, want string }{
		{"/ip/address set where address=198.51.100.1/24 comment=x", "/ip/address set where address=192.0.2.1/24 comment=x", "-4", "192.0.2.1/24"},
		{"/ipv6/address set where address=2001:db8:9::1/64 comment=x", "/ipv6/address set where address=2001:db8::1/64 comment=x", "-6", "2001:db8::1/64"},
	} {
		if _, code := run(tc.miss); code != cli.ExitError || !strings.Contains(errb.String(), "no row matches where") {
			t.Errorf("%s: exit %d %s", tc.miss, code, errb.String())
		}
		mustRun(tc.hit)
		if a := b.NS.Run("ip", tc.fam, "-o", "addr", "show", "dev", "ep0"); !strings.Contains(a, tc.want) {
			t.Errorf("the kernel lost %s: %s", tc.want, a)
		}
	}
}
