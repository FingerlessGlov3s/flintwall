//go:build !linux

package fw

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strconv"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/store"
)

var errNotLinux = errors.New("this needs Linux")

func isolate(*exec.Cmd) {}

func readWorld() (World, error)                { return World{MTU: map[string]int{}}, nil }
func routeTo(netip.Addr) string                { return "" }
func (s *Firewall) sendSets([]setChange) error { return errNotLinux }

// RouteLookup needs Linux.
func RouteLookup(dst, src netip.Addr, mark uint32, iif string) (string, netip.Addr, error) {
	return "", netip.Addr{}, errNotLinux
}

// RouteTypeLookup needs Linux.
func RouteTypeLookup(netip.Addr, uint32, string) string { return "" }

// Listen needs Linux.
func (c *ConnLog) Listen(ctx context.Context) { <-ctx.Done() }

// ifName is the index's own name off Linux, which has no interfaces to ask.
func ifName(p *uint32) string {
	if p == nil || *p == 0 {
		return ""
	}
	return "if" + strconv.FormatUint(uint64(*p), 10)
}

// The helper needs Linux.
func (h *connHelper) stop() {}

type helperSockets struct{}

// ListenGroup needs Linux.
func (c *ConnLog) ListenGroup(ctx context.Context, group uint16) error {
	<-ctx.Done()
	return nil
}

func dumpExpectations() ([]Expectation, error) { return nil, errNotLinux }

// nptProxy needs Linux: proxy-ndp's entries come from conntrack and go in the kernel's tables.
type nptProxy struct{}

func newNPTProxy(func(string, ...any), *store.Dir) *nptProxy { return &nptProxy{} }
func (*nptProxy) Set([]nft.NPTProxy)             {}
func (*nptProxy) Alerts() []string               { return nil }
func (*nptProxy) Entries() []string              { return nil }
func countOffloaded() (int, error)               { return 0, errNotLinux }

func netlinkConntrackStats() (map[string]uint64, error) { return nil, errNotLinux }

func walkConnections(func(*Conn) bool) (map[tuple]string, error) { return nil, errNotLinux }

var endOffloaded = func(offloadEnd) (int, error) { return 0, errNotLinux }

func flushConnections() error { return errNotLinux }

func readCounters() (map[string][2]uint64, error) { return nil, errNotLinux }

func (s *Firewall) readAliasSets(names []string, limit int) (map[string][]nft.Range, error) {
	if len(names) == 0 { // nothing to read, as on Linux, so Actual's unit tests run here
		return map[string][]nft.Range{}, nil
	}
	return nil, errNotLinux
}

var killWalk = func(func(*Conn) bool) (int, int, error) { return 0, 0, errNotLinux }

var destroySocket = func(netip.AddrPort, netip.AddrPort) (bool, error) { return false, errNotLinux }
var sendProbe = func(netip.AddrPort, netip.AddrPort) error { return errNotLinux }
var deleteConns = func([]Conn) (int, error) { return 0, errNotLinux }
