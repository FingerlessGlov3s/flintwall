package run

import (
	"encoding/binary"
	"slices"

	"flintwall.org/flintwall/internal/addon/manifest"
)

// The bind hook (A-799): a cgroup sock_addr program on the addon's cgroup, run by
// the kernel at each bind of an IPv4 or IPv6 socket by any of its processes, which allows a TCP or
// UDP port only if the manifest listens on it with that protocol, or port 0, the kernel's pick. So
// an addon can't take a UDP port the box's own services use, a WireGuard listen port, IPsec's 4500
// or a VPN server's, which Landlock (TCP only on 6.18) doesn't hold. Any other protocol, such as an
// unprivileged ping socket's ICMP, isn't a port and passes. A refused bind answers EPERM.

// Offsets in struct bpf_sock_addr, and the program's instructions, from the kernel's uapi headers.
const (
	sockAddrUserPort = 24
	sockAddrProtocol = 36

	bpfLdxW  = 0x61 // BPF_LDX | BPF_MEM | BPF_W
	bpfJeqK  = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfJa    = 0x05 // BPF_JMP | BPF_JA
	bpfMovK  = 0xb7 // BPF_ALU64 | BPF_MOV | BPF_K
	bpfExit  = 0x95 // BPF_JMP | BPF_EXIT
	protoTCP = 6
	protoUDP = 17
)

// BindPorts are the ports an addon's manifest listens on, by protocol.
func BindPorts(m *manifest.Manifest) (tcp, udp []uint16) {
	for _, l := range m.Capabilities.Network.Listen {
		p := uint16(l.Port)
		switch l.Proto {
		case "tcp":
			tcp = append(tcp, p)
		case "udp":
			udp = append(udp, p)
		}
	}
	slices.Sort(tcp)
	slices.Sort(udp)
	return slices.Compact(tcp), slices.Compact(udp)
}

type bpfInsn struct {
	code     uint8
	dst, src uint8
	off      int16
	imm      int32
}

// BindProgram is the hook's eBPF program, as the bytes BPF_PROG_LOAD takes.
//
//	r2 = ctx->protocol; r3 = ctx->user_port (network order, in the low 16 bits)
//	if r3 == 0 goto allow
//	if r2 == TCP goto tcp; if r2 == UDP goto udp; goto allow
//	tcp: if r3 == port goto allow, for each; goto deny
//	udp: the same
//	deny: r0 = 0; exit
//	allow: r0 = 1; exit
func BindProgram(tcp, udp []uint16) []byte {
	var p []bpfInsn
	type fix struct {
		at    int
		label string
	}
	var fixes []fix
	labels := map[string]int{}
	jeq := func(reg uint8, v int32, label string) {
		fixes = append(fixes, fix{len(p), label})
		p = append(p, bpfInsn{code: bpfJeqK, dst: reg, imm: v})
	}
	ja := func(label string) {
		fixes = append(fixes, fix{len(p), label})
		p = append(p, bpfInsn{code: bpfJa})
	}
	p = append(p, bpfInsn{code: bpfLdxW, dst: 2, src: 1, off: sockAddrProtocol}, bpfInsn{code: bpfLdxW, dst: 3, src: 1, off: sockAddrUserPort})
	jeq(3, 0, "allow")
	jeq(2, protoTCP, "tcp")
	jeq(2, protoUDP, "udp")
	ja("allow")
	for _, b := range []struct {
		label string
		ports []uint16
	}{{"tcp", tcp}, {"udp", udp}} {
		labels[b.label] = len(p)
		for _, port := range b.ports {
			jeq(3, int32(port>>8|port<<8&0xff00), "allow") // network order, as the kernel keeps it
		}
		ja("deny")
	}
	labels["deny"] = len(p)
	p = append(p, bpfInsn{code: bpfMovK, dst: 0, imm: 0}, bpfInsn{code: bpfExit})
	labels["allow"] = len(p)
	p = append(p, bpfInsn{code: bpfMovK, dst: 0, imm: 1}, bpfInsn{code: bpfExit})
	for _, f := range fixes {
		p[f.at].off = int16(labels[f.label] - f.at - 1)
	}
	out := make([]byte, 0, 8*len(p))
	for _, in := range p {
		out = append(out, in.code, in.dst&0xf|in.src<<4)
		out = binary.LittleEndian.AppendUint16(out, uint16(in.off))
		out = binary.LittleEndian.AppendUint32(out, uint32(in.imm))
	}
	return out
}
