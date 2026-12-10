//go:build linux

package relay

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/dhcpwire"
)

func discover4() []byte {
	m := &dhcpwire.Message{Op: 1, HType: 1, HLen: 6, Cookie: true, XID: 7}
	m.Add(53, []byte{1})
	return m.Marshal()
}

// A relay whose option 82 cannot be written drops the request and counts it, instead of sending a
// corrupt option or one without the information it is set to add. Control: ids that fit
// are sent (IPv4: DHCPv4 option 82 has no IPv6 form).
func TestRequestWithAgentInfoThatDoesNotFit(t *testing.T) {
	up, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer up.Close()
	m := Model{Family: 4, MaxHops: 10, AddInfo: true, Policy: "replace",
		Servers: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Local: netip.MustParseAddr("192.0.2.1")}
	giaddr := m.Local

	m.CircuitID, m.RemoteID = bytes.Repeat([]byte{1}, 200), bytes.Repeat([]byte{2}, 100)
	var c Counters
	request4(m, &c, giaddr, discover4(), up)
	if c.AgentInfo.Load() != 1 || c.Requests.Load() != 0 {
		t.Errorf("too long: agent-info drops %d, requests %d", c.AgentInfo.Load(), c.Requests.Load())
	}

	m.CircuitID, m.RemoteID = bytes.Repeat([]byte{1}, 100), bytes.Repeat([]byte{2}, 100)
	var ok Counters
	request4(m, &ok, giaddr, discover4(), up)
	if ok.AgentInfo.Load() != 0 || ok.Requests.Load() != 1 {
		t.Errorf("control: agent-info drops %d, requests %d", ok.AgentInfo.Load(), ok.Requests.Load())
	}
}
