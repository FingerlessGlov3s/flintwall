//go:build linux

package lldp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	solPacket         = 263
	packetAddMember   = 1
	packetIgnoreOut   = 23
	packetMRMulticast = 0
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

type packetConn struct {
	fd     int
	closed atomic.Bool
	use    sync.RWMutex
	idx    int
	name   string
	mac    net.HardwareAddr
}

// Open opens a raw packet socket on a port that hears only LLDP: ETH_P_ALL, because a handler for one
// ethertype does not see the frames a bond or a bridge takes first, filtered by BPF to ethertype 0x88cc
// and to the LLDP group, with the group joined so the NIC passes it, and with our own frames not
// echoed back (PACKET_IGNORE_OUTGOING).
func Open(name string) (Conn, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("there is no interface %s", name)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("a packet socket can't be opened: %v", err)
	}
	fail := func(what string, err error) (Conn, error) {
		unix.Close(fd)
		return nil, fmt.Errorf("%s: %v", what, err)
	}
	// Accept only a frame to 01:80:c2:00:00:0e with ethertype 0x88cc. LLDP has two other groups (the
	// nearest non-TPMR bridge and the nearest customer bridge), and a frame to one of them is not for
	// this agent, whatever a NIC passes up. An LLDPDU is sent untagged, and the kernel takes a VLAN
	// tag off the frame before a packet socket's filter reads it (offset 12 then holds the inner
	// ethertype, whatever the port's offload), so a tagged frame would pass for an untagged one: the
	// filter asks the skb's own tag flag first (R8-NETDEV-LLDP-TAG-1).
	prog := []unix.SockFilter{
		{Code: 0x20, K: 0xfffff030},               // ld  vlan_tag_present (SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT)
		{Code: 0x15, Jt: 0, Jf: 7, K: 0},          // jeq #0 (untagged), else drop
		{Code: 0x20, K: 0},                        // ld  [0]
		{Code: 0x15, Jt: 0, Jf: 5, K: 0x0180c200}, // jeq #0x0180c200, else drop
		{Code: 0x28, K: 4},                        // ldh [4]
		{Code: 0x15, Jt: 0, Jf: 3, K: 0x000e},     // jeq #0x000e, else drop
		{Code: 0x28, K: 12},                       // ldh [12]
		{Code: 0x15, Jt: 0, Jf: 1, K: EtherType},  // jeq #0x88cc, else drop
		{Code: 0x06, K: 0x40000},                  // ret #262144
		{Code: 0x06, K: 0},                        // ret #0
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fail("the LLDP filter can't be attached", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		return fail("the socket can't be bound to "+name, err)
	}
	mreq := struct {
		Ifindex int32
		Typ     uint16
		Alen    uint16
		Addr    [8]byte
	}{Ifindex: int32(ifc.Index), Typ: packetMRMulticast, Alen: 6}
	copy(mreq.Addr[:], Group)
	if _, _, e := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), solPacket, packetAddMember, uintptr(unsafe.Pointer(&mreq)), unsafe.Sizeof(mreq), 0); e != 0 {
		return fail("the LLDP group can't be joined", e)
	}
	// Not every kernel has it (it came in 5.20); without it our own frames are seen and ignored by source.
	_ = unix.SetsockoptInt(fd, solPacket, packetIgnoreOut, 1)
	tv := unix.NsecToTimeval(500e6)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fail("the receive timeout can't be set", err)
	}
	return &packetConn{fd: fd, idx: ifc.Index, name: name, mac: ifc.HardwareAddr}, nil
}

func (c *packetConn) Send(frame []byte) error {
	c.use.RLock()
	defer c.use.RUnlock()
	if c.closed.Load() {
		return errors.New("closed")
	}
	sa := &unix.SockaddrLinklayer{Ifindex: c.idx, Halen: 6}
	copy(sa.Addr[:], Group)
	return unix.Sendto(c.fd, frame, 0, sa)
}

// Recv holds the use lock only for one receive, which the socket's timeout ends within half a
// second, so Close gets in between two of them.
func (c *packetConn) Recv() ([]byte, error) {
	buf := make([]byte, 2048)
	for {
		n, err := c.recvOnce(buf)
		switch {
		case err == nil:
			return buf[:n], nil
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		}
		return nil, err
	}
}

func (c *packetConn) recvOnce(buf []byte) (int, error) {
	c.use.RLock()
	defer c.use.RUnlock()
	if c.closed.Load() {
		return 0, errors.New("closed")
	}
	n, _, err := unix.Recvfrom(c.fd, buf, 0)
	return n, err
}

// Close marks the socket closed, waits for the send or receive in progress to return, and only
// then closes the descriptor, so its number cannot be given to another open while a loop still
// uses it.
func (c *packetConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.use.Lock()
	defer c.use.Unlock()
	return unix.Close(c.fd)
}

func (c *packetConn) MAC() net.HardwareAddr { return c.mac }
func (c *packetConn) Index() uint32         { return uint32(c.idx) }

func (c *packetConn) Carrier() bool {
	b, err := os.ReadFile("/sys/class/net/" + c.name + "/carrier")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// PhysicalPorts lists the box's Ethernet ports that are real devices: a device behind them, no
// wireless, and ARP type Ethernet.
func PhysicalPorts() []string {
	ents, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		base := "/sys/class/net/" + e.Name()
		if _, err := os.Stat(base + "/device"); err != nil {
			continue
		}
		if _, err := os.Stat(base + "/wireless"); err == nil {
			continue
		}
		if t, err := os.ReadFile(base + "/type"); err != nil || strings.TrimSpace(string(t)) != "1" {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// ChassisMAC is the lowest permanent MAC of the physical ports, so the chassis ID does not change with a
// reboot, a bond's address or a rename.
func ChassisMAC() (net.HardwareAddr, error) {
	var best net.HardwareAddr
	for _, n := range PhysicalPorts() {
		m, err := permMAC(n)
		if err != nil || len(m) != 6 {
			if m, err = sysfsMAC(n); err != nil || len(m) != 6 {
				continue
			}
		}
		if best == nil || string(m) < string(best) {
			best = m
		}
	}
	if best == nil {
		// No physical port is visible (a box in a network namespace or a container, as the lab runs it):
		// the lowest address of any Ethernet-type interface, which is stable while the interfaces are.
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			if len(i.HardwareAddr) == 6 && i.Flags&net.FlagLoopback == 0 && (best == nil || string(i.HardwareAddr) < string(best)) {
				best = append(net.HardwareAddr(nil), i.HardwareAddr...)
			}
		}
	}
	if best == nil {
		return nil, errors.New("no Ethernet interface has an address")
	}
	return best, nil
}

// sysfsMAC is a port's address from sysfs, when the kernel says it is the permanent one (addr_assign_type
// 0). It is the way when the ethtool ioctl can't see the port, as from a network namespace.
func sysfsMAC(name string) (net.HardwareAddr, error) {
	t, err := os.ReadFile("/sys/class/net/" + name + "/addr_assign_type")
	if err != nil || strings.TrimSpace(string(t)) != "0" {
		return nil, errors.New("not a permanent address")
	}
	b, err := os.ReadFile("/sys/class/net/" + name + "/address")
	if err != nil {
		return nil, err
	}
	return net.ParseMAC(strings.TrimSpace(string(b)))
}

func permMAC(name string) (net.HardwareAddr, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var pa struct {
		Cmd, Size uint32
		Data      [32]byte
	}
	pa.Cmd, pa.Size = 0x20, 32 // ETHTOOL_GPERMADDR
	var ifr struct {
		Name [16]byte
		Data uintptr
		_    [16]byte
	}
	copy(ifr.Name[:], name)
	ifr.Data = uintptr(unsafe.Pointer(&pa))
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr))); e != 0 {
		return nil, e
	}
	if pa.Size != 6 {
		return nil, errors.New("not a 6 byte address")
	}
	return net.HardwareAddr(append([]byte(nil), pa.Data[:6]...)), nil
}
