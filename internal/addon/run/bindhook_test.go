package run

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
)

// runBind runs the bind hook's program on a bind of port by protocol, in an interpreter of the few
// instructions it uses, and returns what the kernel would act on: 1 allows, 0 refuses.
func runBind(t *testing.T, prog []byte, protocol uint32, port uint16) uint64 {
	t.Helper()
	ctx := make([]byte, 72)
	binary.LittleEndian.PutUint32(ctx[sockAddrProtocol:], protocol)
	binary.BigEndian.PutUint16(ctx[sockAddrUserPort:], port) // network order, as the kernel keeps it
	var r [11]uint64
	for pc, steps := 0, 0; steps < 1000; steps++ {
		if (pc+1)*8 > len(prog) {
			t.Fatalf("ran off the end at %d", pc)
		}
		in := prog[pc*8 : pc*8+8]
		code, dst, src := in[0], in[1]&0xf, in[1]>>4
		off, imm := int(int16(binary.LittleEndian.Uint16(in[2:]))), int64(int32(binary.LittleEndian.Uint32(in[4:])))
		pc++
		switch code {
		case bpfLdxW:
			if src != 1 {
				t.Fatalf("a load from r%d", src)
			}
			r[dst] = uint64(binary.LittleEndian.Uint32(ctx[off:]))
		case bpfJeqK:
			if r[dst] == uint64(imm) {
				pc += off
			}
		case bpfJa:
			pc += off
		case bpfMovK:
			r[dst] = uint64(imm)
		case bpfExit:
			return r[0]
		default:
			t.Fatalf("an instruction this interpreter doesn't know: %#x", code)
		}
	}
	t.Fatal("no exit")
	return 0
}

// S-5 (A-799): with port-mapping's real manifest, a bind is allowed for each port it listens on with
// that protocol, and for port 0; refused for a UDP port it doesn't list, WireGuard's, IPsec's NAT
// traversal, VXLAN's, and for a listed port by the other protocol. ICMP isn't a port and passes. The
// expectations are this test's own reading of the manifest's JSON.
func TestBindHook(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "addons", "port-mapping", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	tcp, udp := BindPorts(m)
	if len(tcp) == 0 || len(udp) == 0 {
		t.Fatalf("port-mapping listens on tcp %v, udp %v", tcp, udp)
	}
	prog := BindProgram(tcp, udp)
	for _, l := range m.Capabilities.Network.Listen {
		proto, other := uint32(protoUDP), uint32(protoTCP)
		if l.Proto == "tcp" {
			proto, other = protoTCP, protoUDP
		}
		if got := runBind(t, prog, proto, uint16(l.Port)); got != 1 {
			t.Errorf("%s/%d, which it listens on, refused", l.Proto, l.Port)
		}
		listedBoth := false
		for _, o := range m.Capabilities.Network.Listen {
			listedBoth = listedBoth || o.Port == l.Port && o.Proto != l.Proto
		}
		if got := runBind(t, prog, other, uint16(l.Port)); got != 0 && !listedBoth {
			t.Errorf("port %d by the other protocol allowed", l.Port)
		}
	}
	for _, p := range []uint16{51820, 4500, 4789, 5353, 1194} {
		if got := runBind(t, prog, protoUDP, p); got != 0 {
			t.Errorf("udp/%d, which it doesn't list, allowed", p)
		}
	}
	if runBind(t, prog, protoUDP, 0) != 1 || runBind(t, prog, protoTCP, 0) != 1 {
		t.Error("port 0, the kernel's pick, refused")
	}
	if runBind(t, prog, 1, 7) != 1 || runBind(t, prog, 58, 7) != 1 {
		t.Error("an ICMP socket's bind refused")
	}
	// No listens at all: only port 0.
	none := BindProgram(nil, nil)
	if runBind(t, none, protoUDP, 1900) != 0 || runBind(t, none, protoTCP, 8080) != 0 || runBind(t, none, protoUDP, 0) != 1 {
		t.Error("an addon that listens on nothing")
	}
}
