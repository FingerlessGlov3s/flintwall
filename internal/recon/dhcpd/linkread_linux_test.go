//go:build linux

package dhcpd

import (
	"errors"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/compile/kea"
)

// A failed read of the links keeps the last good read, so the servers do not all
// "wait for their interface" and the plan does not stop them. The control is a read that works
// and finds the link gone: that is an answer.
func TestFailedLinkReadKeepsTheLastGoodRead(t *testing.T) {
	orig := readAddrsDump
	defer func() { readAddrsDump = orig }()
	good := map[string][]kea.Addr{"lan0": {{Prefix: netip.MustParsePrefix("192.0.2.1/24"), Static: true}}}
	readAddrsDump = func() (map[string][]kea.Addr, error) { return good, nil }
	if got := readAddrs(); len(got["lan0"]) != 1 {
		t.Fatalf("good read: %v", got)
	}
	readAddrsDump = func() (map[string][]kea.Addr, error) { return nil, errors.New("interrupted") }
	if got := readAddrs(); len(got["lan0"]) != 1 {
		t.Fatalf("a failed read must keep the last good read: %v", got)
	}
	readAddrsDump = func() (map[string][]kea.Addr, error) { return map[string][]kea.Addr{}, nil }
	if got := readAddrs(); len(got) != 0 {
		t.Fatalf("a read that works and finds no link is an empty answer: %v", got)
	}
}
