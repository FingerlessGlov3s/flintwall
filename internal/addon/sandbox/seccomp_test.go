package sandbox

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

// call builds a struct seccomp_data for the VM. The kernel loads native-order words and the VM
// network-order ones, so each 32-bit word is written big-endian at its native offset: what the
// filter reads is then what the kernel would read.
func call(arch, nr uint32, args ...uint64) []byte {
	b := make([]byte, 64)
	binary.BigEndian.PutUint32(b[offNr:], nr)
	binary.BigEndian.PutUint32(b[offArch:], arch)
	for i, a := range args {
		binary.BigEndian.PutUint32(b[offArg0+8*i:], uint32(a))
		binary.BigEndian.PutUint32(b[offArg0+8*i+4:], uint32(a>>32))
	}
	return b
}

func vm(t *testing.T) *bpf.VM { return vmFor(t, Sockopts{}) }

func vmFor(t *testing.T, so Sockopts) *bpf.VM {
	t.Helper()
	p, err := Filter(so)
	if err != nil {
		t.Fatal(err)
	}
	v, err := bpf.NewVM(p)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func run(t *testing.T, v *bpf.VM, in []byte) uint32 {
	t.Helper()
	r, err := v.Run(in)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(r)
}

// S-9 (A-798): socket by type and protocol, ioctl by request, and the setsockopt options no grant
// opens, each refusal beside its allowed control, with the high bits the kernel ignores set too.
func TestSeccompArguments(t *testing.T) {
	x := uint32(auditArchX8664)
	const nb, cx = 0x800, 0x80000
	hi := uint64(1) << 32
	cases := []struct {
		name string
		in   []byte
		want uint32
	}{
		{"tcp", call(x, 41, afInet, sockStream, 0), RetAllow},
		{"tcp, IPPROTO_TCP, both flags", call(x, 41, afInet6, sockStream|nb|cx, ipprotoTCP), RetAllow},
		{"udp", call(x, 41, afInet6, sockDgram|cx, ipprotoUDP), RetAllow},
		{"ping", call(x, 41, afInet, sockDgram, ipprotoICMP), RetAllow},
		{"ping6", call(x, 41, afInet6, sockDgram, ipprotoICMPv6), RetAllow},
		{"unix seqpacket", call(x, 41, afUnix, sockSeqpacket|cx, 0), RetAllow},
		{"high bits on type and protocol", call(x, 41, afInet|hi, sockStream|hi, ipprotoTCP|hi), RetAllow},
		{"raw", call(x, 41, afInet, 3, 255), RetEPERM},
		{"mptcp", call(x, 41, afInet, sockStream, 262), RetEPERM},
		{"sctp", call(x, 41, afInet6, sockStream, 132), RetEPERM},
		{"udplite", call(x, 41, afInet, sockDgram, 136), RetEPERM},
		{"udp on a stream", call(x, 41, afInet, sockStream, ipprotoUDP), RetEPERM},
		{"seqpacket on inet", call(x, 41, afInet, sockSeqpacket, 0), RetEPERM},
		{"unix with a protocol", call(x, 41, afUnix, sockStream, 1), RetEPERM},
		{"ioctl FIONBIO", call(x, 16, 3, 0x5421), RetAllow},
		{"ioctl TCGETS", call(x, 16, 1, 0x5401), RetAllow},
		{"ioctl SIOCGIFINDEX", call(x, 16, 3, 0x8933|hi), RetAllow},
		{"ioctl SIOCSIFFLAGS", call(x, 16, 3, 0x8914), RetEPERM},
		{"ioctl SIOCGIFCONF", call(x, 16, 3, 0x8912), RetEPERM},
		{"ioctl TIOCSTI", call(x, 16, 0, 0x5412), RetEPERM},
		{"setsockopt TCP_ULP", call(x, 54, 3, 6, 31, 0, 4), RetEPERM},
		{"setsockopt SO_ATTACH_FILTER", call(x, 54, 3, 1, 26, 0, 16), RetEPERM},
		{"setsockopt SO_ATTACH_BPF", call(x, 54, 3, 1|hi, 50|hi, 0, 4), RetEPERM},
		{"setsockopt TCP_NODELAY", call(x, 54, 3, 6, 1, 0, 4), RetAllow},
		{"setsockopt IP_LOCAL_PORT_RANGE", call(x, 54, 3, 0, 51, 0, 4), RetEPERM},
		{"setsockopt IP_LOCAL_PORT_RANGE, high bits", call(x, 54, 3, 0|hi, 51|hi, 0, 4), RetEPERM},
		{"setsockopt IP_TOS, the control", call(x, 54, 3, 0, 1, 0, 4), RetAllow},
	}
	for _, so := range []Sockopts{{}, {BindToDevice: true, MulticastIf: true}} {
		v := vmFor(t, so)
		for _, c := range cases {
			if got := run(t, v, c.in); got != c.want {
				t.Errorf("%+v %s: got %#x, want %#x", so, c.name, got, c.want)
			}
		}
	}
}

// Each refusal has its allowed control beside it, so a filter that refused everything, or allowed
// everything, fails.
func TestSeccompRefusesWithControls(t *testing.T) {
	v := vm(t)
	x := uint32(auditArchX8664)
	cases := []struct {
		name string
		in   []byte
		want uint32
	}{
		{"read", call(x, 0), RetAllow},
		{"socket AF_INET", call(x, 41, afInet, 1), RetAllow},
		{"socket AF_INET6", call(x, 41, afInet6, 2), RetAllow},
		{"socket AF_UNIX", call(x, 41, afUnix, 1), RetAllow},
		{"socket AF_NETLINK", call(x, 41, 16, 3), RetEPERM},
		{"socket AF_PACKET", call(x, 41, 17, 3), RetEPERM},
		{"socketpair AF_UNIX", call(x, 53, afUnix), RetAllow},
		{"socketpair AF_INET", call(x, 53, afInet), RetEPERM},
		{"clone a thread", call(x, 56, 0x003d0f00), RetAllow},
		{"clone CLONE_NEWUSER", call(x, 56, 0x10000000|0x11), RetEPERM},
		{"clone CLONE_NEWNET", call(x, 56, 0x40000000), RetEPERM},
		{"clone CLONE_NEWTIME", call(x, 56, 0x80), RetEPERM},
		{"clone3", call(x, 435), RetENOSYS},
		{"prctl PR_SET_NAME", call(x, 157, prSetName), RetAllow},
		{"prctl PR_SET_DUMPABLE", call(x, 157, 4), RetEPERM},
		{"prctl PR_SET_SECCOMP", call(x, 157, 22), RetEPERM},
		{"prctl PR_SET_VMA", call(x, 157, prSetVMA), RetAllow},
		{"unknown number", call(x, 9999), RetEPERM},
		{"x32 read", call(x, x32Bit|0), RetEPERM},
		{"i386 arch", call(0x40000003, 0), RetKill},
	}
	for _, c := range cases {
		if got := run(t, v, c.in); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	for name, nr := range Denied {
		if _, ok := Syscalls[nr]; ok {
			t.Errorf("%s (%d) is on the allowlist", name, nr)
		}
		if got := run(t, v, call(x, nr)); got != RetEPERM {
			t.Errorf("%s: got %#x, want EPERM", name, got)
		}
	}
	// Every call on the list with no rule is let through: the filter doesn't drop one by a wrong
	// jump.
	for nr, r := range Syscalls {
		if r == anyArgs {
			if got := run(t, v, call(x, nr)); got != RetAllow {
				t.Errorf("syscall %d is on the list and got %#x", nr, got)
			}
		}
	}
}

// The options that pick an interface, as this test's own list from the kernel's uapi headers, not
// the package's: each refused without its grant and let through with it (A-780). mc marks the two
// a multicast listen grants as well as bind-to-device.
var ifaceOpts = []struct {
	name       string
	level, opt uint64
	mc         bool
}{
	{"SO_BINDTODEVICE", 1, 25, false},
	{"SO_BINDTOIFINDEX", 1, 62, false},
	{"IP_UNICAST_IF", 0, 50, false},
	{"IP_MULTICAST_IF", 0, 32, true},
	{"IPV6_MULTICAST_IF", 41, 17, true},
	{"IPV6_UNICAST_IF", 41, 76, false},
	{"IPV6_PKTINFO", 41, 50, false},
}

// Options that pick no interface, which every grant lets through: the controls, so a filter that
// refused all of setsockopt fails. Some share a number with a refused option at another level.
var otherOpts = []struct {
	name       string
	level, opt uint64
}{
	{"SO_REUSEADDR", 1, 2}, {"SO_RCVBUF", 1, 8}, {"SO_KEEPALIVE", 1, 9},
	{"IP_TTL", 0, 2}, {"IP_PKTINFO (receive)", 0, 8}, {"IP_ADD_MEMBERSHIP", 0, 35}, {"IP_RECVERR", 0, 11},
	{"IPV6_V6ONLY", 41, 26}, {"IPV6_RECVPKTINFO", 41, 49}, {"IPV6_ADD_MEMBERSHIP", 41, 20},
	{"TCP_NODELAY", 6, 1},
	{"level 0, SO_BINDTODEVICE's number", 0, 25}, {"SOL_UDP, SO_ATTACH_BPF's number", 17, 50},
	{"SOL_TCP, IPV6_PKTINFO's number", 6, 50}, {"SOL_UDP, SO_BINDTOIFINDEX's number", 17, 62},
}

func TestSeccompInterfaceOptions(t *testing.T) {
	x := uint32(auditArchX8664)
	const setsockopt, fd = 54, 3
	grants := []struct {
		name string
		so   Sockopts
	}{
		{"no grant", Sockopts{}},
		{"a multicast listen", Sockopts{MulticastIf: true}},
		{"bind-to-device", Sockopts{BindToDevice: true}},
		{"both", Sockopts{BindToDevice: true, MulticastIf: true}},
	}
	for _, g := range grants {
		v := vmFor(t, g.so)
		for _, o := range ifaceOpts {
			want := uint32(RetEPERM)
			if g.so.BindToDevice || o.mc && g.so.MulticastIf {
				want = RetAllow
			}
			if got := run(t, v, call(x, setsockopt, fd, o.level, o.opt, 0, 4)); got != want {
				t.Errorf("%s: setsockopt %s got %#x, want %#x", g.name, o.name, got, want)
			}
			// The kernel reads an int's low 32 bits, so bits above them must not let it through.
			hi := uint64(1) << 32
			if got := run(t, v, call(x, setsockopt, fd, o.level|hi, o.opt|hi, 0, 4)); got != want {
				t.Errorf("%s: setsockopt %s with high bits set got %#x, want %#x", g.name, o.name, got, want)
			}
			// getsockopt reads which interface; it chooses nothing.
			if got := run(t, v, call(x, 55, fd, o.level, o.opt, 0, 0)); got != RetAllow {
				t.Errorf("%s: getsockopt %s got %#x", g.name, o.name, got)
			}
		}
		for _, o := range otherOpts {
			if got := run(t, v, call(x, setsockopt, fd, o.level, o.opt, 0, 4)); got != RetAllow {
				t.Errorf("%s: setsockopt %s, which picks no interface, got %#x", g.name, o.name, got)
			}
		}
		// The rest of the filter is the same whatever the grant.
		if got := run(t, v, call(x, 41, 16, 3)); got != RetEPERM {
			t.Errorf("%s: socket AF_NETLINK got %#x", g.name, got)
		}
		if got := run(t, v, call(x, 41, afInet6, 2)); got != RetAllow {
			t.Errorf("%s: socket AF_INET6 got %#x", g.name, got)
		}
	}
	// The package's list is this test's: nothing added to one and not the other.
	if len(IfaceOptions) != len(ifaceOpts) {
		t.Errorf("the package refuses %d options, this test knows %d", len(IfaceOptions), len(ifaceOpts))
	}
	for i, o := range ifaceOpts {
		if i < len(IfaceOptions) {
			p := IfaceOptions[i]
			if p.Name != o.name || uint64(p.Level) != o.level || uint64(p.Opt) != o.opt || p.MulticastIf != o.mc {
				t.Errorf("IfaceOptions[%d] is %+v, the uapi headers say %+v", i, p, o)
			}
		}
	}
}
