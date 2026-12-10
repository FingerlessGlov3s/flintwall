package fw

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// The protocol filter takes a name or a number, and a view filter that doesn't parse is refused
// and does not list everything. Numbers are written out by hand from the protocol registry. IPv4 and IPv6.
func TestConnectionFiltersDoWhatTheirHelpSays(t *testing.T) {
	tcp4 := Conn{Protocol: "tcp", ProtoNum: 6, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.1")}
	icmp6 := Conn{Protocol: "ipv6-icmp", ProtoNum: 58, Src: netip.MustParseAddr("2001:db8::1"), Dst: netip.MustParseAddr("2001:db8::2")}
	udpNoNum := Conn{Protocol: "udp"} // a row that only has its name
	for _, c := range []struct {
		x    Conn
		want string
		hit  bool
	}{
		{tcp4, "tcp", true}, {tcp4, "6", true}, {tcp4, "17", false}, {tcp4, "udp", false},
		{icmp6, "58", true}, {icmp6, "ipv6-icmp", true}, {icmp6, "1", false}, {icmp6, "icmp", false},
		{udpNoNum, "17", true}, {udpNoNum, "udp", true}, {udpNoNum, "6", false},
		{tcp4, "", true},
	} {
		if got := connMatches(nil, c.x, map[string]string{"protocol": c.want}); got != c.hit {
			t.Errorf("%s connection, protocol=%q: %v, want %v", c.x.Protocol, c.want, got, c.hit)
		}
	}
	stamps(t, "1")
	for _, v := range []string{"5m", "abc", "-1", "1.5"} {
		for _, k := range []string{"min-age", "max-timeout"} {
			// An argument's refusal, never the view's size.
			var ae *recon.ArgError
			if err := checkConnFilter(map[string]string{k: v}); !errors.As(err, &ae) || ae.Arg != k || errors.Is(err, recon.ErrViewTooBig) {
				t.Errorf("%s=%q was not refused as its argument: %v", k, v, err)
			}
		}
	}
	for _, v := range []string{"", "0", "300"} {
		if err := checkConnFilter(map[string]string{"min-age": v, "max-timeout": v}); err != nil {
			t.Errorf("control: %q refused: %v", v, err)
		}
	}
}

// stamps sets what nf_conntrack_timestamp reads, for the test.
func stamps(t *testing.T, v string) {
	t.Helper()
	saved := tsProc
	t.Cleanup(func() { tsProc = saved })
	tsProc = filepath.Join(t.TempDir(), "nf_conntrack_timestamp")
	if v != "" {
		if err := os.WriteFile(tsProc, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A yes/no filter takes yes, true, no and false, and refuses anything else as its argument
// rather than read it as no; a connection whose age is not known passes min-age=0, as every connection
// is at least that old, and min-age past 0 is refused while the kernel records no start times (or they
// can't be read), rather than answer with nothing. Controls: the yes/no words filter as before, IPv4
// and IPv6, and with start times on, a known age is filtered by min-age.
func TestConnectionFilterWordsAndUnknownAges(t *testing.T) {
	nat4 := Conn{Protocol: "tcp", Src: netip.MustParseAddr("192.0.2.1"), SrcNAT: true, Age: -1}
	plain6 := Conn{Protocol: "udp", Src: netip.MustParseAddr("2001:db8::1"), Age: 600}
	for _, k := range connYesNo {
		for _, v := range []string{"y", "on", "1", "maybe"} {
			var ae *recon.ArgError
			if err := checkConnFilter(map[string]string{k: v}); !errors.As(err, &ae) || ae.Arg != k {
				t.Errorf("%s=%q was not refused: %v", k, v, err)
			}
		}
		for _, v := range []string{"yes", "true", "no", "false"} {
			if err := checkConnFilter(map[string]string{k: v}); err != nil {
				t.Errorf("control: %s=%q refused: %v", k, v, err)
			}
		}
	}
	if !connMatches(nil, nat4, map[string]string{"srcnat": "yes"}) || connMatches(nil, plain6, map[string]string{"srcnat": "true"}) || !connMatches(nil, plain6, map[string]string{"srcnat": "no"}) {
		t.Error("control: srcnat no longer filters")
	}
	if !connMatches(nil, nat4, map[string]string{"min-age": "0"}) {
		t.Error("a connection of unknown age is hidden by min-age=0")
	}
	for _, ts := range []string{"0", ""} {
		stamps(t, ts)
		var ae *recon.ArgError
		if err := checkConnFilter(map[string]string{"min-age": "60"}); !errors.As(err, &ae) || ae.Arg != "min-age" {
			t.Errorf("start times %q: min-age=60 was not refused: %v", ts, err)
		}
		if err := checkConnFilter(map[string]string{"min-age": "0"}); err != nil {
			t.Errorf("start times %q: min-age=0 refused: %v", ts, err)
		}
	}
	stamps(t, "1")
	if err := checkConnFilter(map[string]string{"min-age": "60"}); err != nil {
		t.Errorf("control: start times on, min-age=60 refused: %v", err)
	}
	if !connMatches(nil, plain6, map[string]string{"min-age": "300"}) || connMatches(nil, plain6, map[string]string{"min-age": "900"}) || connMatches(nil, nat4, map[string]string{"min-age": "1"}) {
		t.Error("min-age does not filter a known age, or lets an unknown one past 0")
	}
}
