//go:build linux

package sandbox

import (
	"testing"

	"golang.org/x/net/bpf"
)

// A-5747: the web process may make one non-Unix socket, the raw NETLINK_ROUTE one Go's net package uses to name
// an interface. Its two stacked filters are run here as the kernel stacks them (the more restrictive answer
// wins), with each refusal beside its allowed control: the same family with another protocol, another type,
// and the other families the process must never make. The numbers are written out from the kernel's headers
// (AF_NETLINK 16, AF_PACKET 17, SOCK_RAW 3, SOCK_DGRAM 2, SOCK_CLOEXEC 02000000, NETLINK_NETFILTER 12).
func TestWebProfileAllowsOnlyARawRouteNetlinkSocket(t *testing.T) {
	first, err := noInetFilter()
	if err != nil {
		t.Fatal(err)
	}
	second, err := FilterProfile(WebProfile(1234))
	if err != nil {
		t.Fatal(err)
	}
	vms := make([]*bpf.VM, 2)
	for i, p := range [][]bpf.Instruction{first, second} {
		if vms[i], err = bpf.NewVM(p); err != nil {
			t.Fatal(err)
		}
	}
	x := uint32(auditArchX8664)
	stacked := func(in []byte) uint32 {
		t.Helper()
		out := uint32(RetAllow)
		for _, v := range vms {
			if r := run(t, v, in); r != RetAllow {
				out = r
			}
		}
		return out
	}
	const cloexec = 0o2000000
	cases := []struct {
		name string
		in   []byte
		want uint32
	}{
		{"AF_NETLINK, SOCK_RAW|CLOEXEC, NETLINK_ROUTE (Go's call)", call(x, 41, 16, 3|cloexec, 0), RetAllow},
		{"AF_NETLINK, SOCK_RAW, NETLINK_ROUTE", call(x, 41, 16, 3, 0), RetAllow},
		{"AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER", call(x, 41, 16, 3|cloexec, 12), RetEPERM},
		{"AF_NETLINK, SOCK_RAW, NETLINK_KOBJECT_UEVENT", call(x, 41, 16, 3|cloexec, 15), RetEPERM},
		{"AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE", call(x, 41, 16, 2|cloexec, 0), RetEPERM},
		{"AF_NETLINK, SOCK_STREAM, NETLINK_ROUTE", call(x, 41, 16, 1, 0), RetEPERM},
		{"AF_PACKET, SOCK_RAW", call(x, 41, 17, 3, 0), RetEPERM},
		{"AF_INET, SOCK_STREAM", call(x, 41, afInet, 1, 0), RetEPERM},
		{"AF_INET6, SOCK_DGRAM", call(x, 41, afInet6, 2, 0), RetEPERM},
		{"AF_UNIX, SOCK_STREAM (control)", call(x, 41, afUnix, 1, 0), RetAllow},
		{"AF_UNIX, SOCK_STREAM|CLOEXEC (control)", call(x, 41, afUnix, 1|cloexec, 0), RetAllow},
		{"socketpair AF_UNIX (dropped)", call(x, 53, afUnix, 1, 0), RetEPERM},
	}
	for _, c := range cases {
		if got := stacked(c.in); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	// The narrower profile for the web process does not widen the fetch child's: it still takes a datagram netlink one.
	fetch, err := FilterProfile(Profile{Netlink: true, NoUnix: true})
	if err != nil {
		t.Fatal(err)
	}
	fv, err := bpf.NewVM(fetch)
	if err != nil {
		t.Fatal(err)
	}
	if got := run(t, fv, call(x, 41, 16, 2, 0)); got != RetAllow {
		t.Errorf("the image-fetch profile's datagram netlink socket: %#x, want allowed", got)
	}
}
