//go:build linux

package relay

import (
	"net"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/dhcpwire"
)

// A reply whose option 82 does not parse is dropped and counted by a relay that checks the
// circuit id, as a mismatching id is. The control is a reply with this relay's own circuit id, which
// is delivered (IPv4: option 82 has no IPv6 form).
func TestReplyWithUnreadableAgentInfoIsDropped(t *testing.T) {
	down, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer down.Close()
	srv := netip.MustParseAddr("127.0.0.1")
	m := Model{Family: 4, AddInfo: true, Policy: "replace", CircuitID: []byte("lan0"), Servers: []netip.Addr{srv}, Local: netip.MustParseAddr("192.0.2.1")}
	reply := func(info []byte) []byte {
		r := &dhcpwire.Message{Op: 2, HType: 1, HLen: 6, Cookie: true, XID: 7, GIAddr: m.Local, CIAddr: srv}
		r.Add(53, []byte{5})
		r.Add(82, info)
		return r.Marshal()
	}
	in := routeIndex(srv)
	try := func(info []byte) *Counters {
		var c Counters
		reply4(m, &c, nil, m.Local, reply(info), netip.AddrPortFrom(srv, 67), in, down, 0, nil)
		return &c
	}
	good := try([]byte{1, 4, 'l', 'a', 'n', '0'})
	if good.Replies.Load() != 1 || good.AgentInfo.Load() != 0 {
		t.Fatalf("control: replies %d, agent-info drops %d", good.Replies.Load(), good.AgentInfo.Load())
	}
	other := try([]byte{1, 4, 'o', 't', 'h', 'r'})
	if other.Replies.Load() != 0 || other.AgentInfo.Load() != 1 {
		t.Errorf("another relay's id: replies %d, drops %d", other.Replies.Load(), other.AgentInfo.Load())
	}
	cut := try([]byte{1, 9, 'l', 'a'}) // a sub-option that runs past the end
	if cut.Replies.Load() != 0 || cut.AgentInfo.Load() != 1 {
		t.Errorf("an unreadable option 82: replies %d, drops %d", cut.Replies.Load(), cut.AgentInfo.Load())
	}
}
