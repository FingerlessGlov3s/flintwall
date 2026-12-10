package fetch_test

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/net/bpf"

	"flintwall.org/flintwall/internal/addon/sandbox"
	"flintwall.org/flintwall/internal/container/fetch"
)

// call builds a struct seccomp_data for the filter VM, each 32-bit word big-endian at its native
// offset, as the addon filter's own tests do.
func call(nr uint32, args ...uint64) []byte {
	b := make([]byte, 64)
	binary.BigEndian.PutUint32(b[0:], nr)
	binary.BigEndian.PutUint32(b[4:], 0xc000003e)
	for i, a := range args {
		binary.BigEndian.PutUint32(b[16+8*i:], uint32(a))
		binary.BigEndian.PutUint32(b[16+8*i+4:], uint32(a>>32))
	}
	return b
}

// The child's profile (A-2665): what a registry client does is allowed, each thing it never does is
// refused, and each refusal has its control beside it so a filter that refuses everything, or allows
// everything, fails.
func TestFetchProfileAllowsWhatItNeedsAndNothingElse(t *testing.T) {
	p, err := sandbox.FilterProfile(fetch.Profile(4242))
	if err != nil {
		t.Fatal(err)
	}
	vm, err := bpf.NewVM(p)
	if err != nil {
		t.Fatal(err)
	}
	const (
		stream, dgram, raw = 1, 2, 3
		cloexec            = 0x80000
		inet, inet6, unix  = 2, 10, 1
		netlink, packet    = 16, 17
	)
	cases := []struct {
		name string
		in   []byte
		want uint32
	}{
		// What a client makes: files, TCP and UDP on both families, threads, the interface listing.
		{"openat", call(257), sandbox.RetAllow},
		{"read", call(0), sandbox.RetAllow},
		{"write", call(1), sandbox.RetAllow},
		{"futex", call(202), sandbox.RetAllow},
		{"epoll_pwait", call(281), sandbox.RetAllow},
		{"tcp4", call(41, inet, stream|cloexec, 0), sandbox.RetAllow},
		{"tcp6", call(41, inet6, stream|cloexec, 0), sandbox.RetAllow},
		{"udp6 for the resolver", call(41, inet6, dgram|cloexec, 0), sandbox.RetAllow},
		{"netlink route raw", call(41, netlink, raw|cloexec, 0), sandbox.RetAllow},
		{"netlink route datagram", call(41, netlink, dgram|cloexec, 0), sandbox.RetAllow},
		{"a thread", call(56, 0x00010f00), sandbox.RetAllow},
		{"no_new_privs", call(157, 38), sandbox.RetAllow},
		// The Go runtime signals its own threads, and only those.
		{"tgkill of its own thread group", call(234, 4242, 4243, 23), sandbox.RetAllow},
		// What it never does.
		{"tgkill of another process", call(234, 1, 1, 9), sandbox.RetEPERM},
		{"clone with no thread flag, which is fork", call(56, 0x11), sandbox.RetEPERM},
		{"a thread that also asks for a namespace", call(56, 0x00010f00|0x00020000), sandbox.RetEPERM},
		{"tkill", call(200, 4243, 9), sandbox.RetEPERM},
		{"rt_sigqueueinfo", call(129, 1, 9), sandbox.RetEPERM},
		{"pidfd_open", call(434, 1, 0), sandbox.RetEPERM},
		{"pidfd_send_signal", call(424, 3, 9), sandbox.RetEPERM},
		{"execve", call(59), sandbox.RetEPERM},
		{"fork", call(57), sandbox.RetEPERM},
		{"vfork", call(58), sandbox.RetEPERM},
		{"kill", call(62), sandbox.RetEPERM},
		{"ptrace", call(101), sandbox.RetEPERM},
		{"a unix socket", call(41, unix, stream, 0), sandbox.RetEPERM},
		{"socketpair", call(53, unix, stream, 0), sandbox.RetEPERM},
		{"a packet socket", call(41, packet, raw, 0), sandbox.RetEPERM},
		{"a raw IPv6 socket", call(41, inet6, raw, 58), sandbox.RetEPERM},
		{"netlink netfilter", call(41, netlink, raw, 12), sandbox.RetEPERM},
		{"netlink of a type no client makes", call(41, netlink, 5, 0), sandbox.RetEPERM},
		{"netlink generic", call(41, netlink, dgram, 16), sandbox.RetEPERM},
		{"a namespace", call(56, 0x00020000), sandbox.RetEPERM},
		{"make it dumpable again", call(157, 4, 1), sandbox.RetEPERM},
		{"mount", call(165), sandbox.RetEPERM},
		{"bpf", call(321), sandbox.RetEPERM},
		{"setuid", call(105), sandbox.RetEPERM},
	}
	for _, c := range cases {
		got, err := vm.Run(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if uint32(got) != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, uint32(got), c.want)
		}
	}
	// Controls: with no process given, tgkill of any group is the addon's to make, and the addon's own
	// clone with no thread flag still works.
	op, _ := sandbox.FilterProfile(fetch.Profile(0))
	ovm, _ := bpf.NewVM(op)
	if got, _ := ovm.Run(call(234, 1, 1, 9)); uint32(got) != sandbox.RetAllow {
		t.Error("with no tgid given, tgkill is refused")
	}
	// The addon's own profile is untouched by the fetch child's: execve, fork and a unix socket are
	// its to make, so the narrowing is the fetch child's alone.
	ap, _ := sandbox.Filter(sandbox.Sockopts{})
	avm, _ := bpf.NewVM(ap)
	for _, in := range [][]byte{call(59), call(57), call(41, unix, stream, 0), call(56, 0x11), call(200, 1, 9), call(234, 1, 1, 9)} {
		if got, _ := avm.Run(in); uint32(got) != sandbox.RetAllow {
			t.Errorf("the addon filter refuses call %d: %#x", binary.BigEndian.Uint32(in), uint32(got))
		}
	}
	if got, _ := avm.Run(call(41, netlink, raw, 0)); uint32(got) != sandbox.RetEPERM {
		t.Error("the addon filter allows a netlink socket")
	}
}

// A child killed at its memory limit is named in the error, not left as a bare broken pipe; with no
// reason known the error is the pipe's alone, which is the control.
func TestDeadChildSaysWhy(t *testing.T) {
	for _, why := range []string{"it hit the limit", ""} {
		toChild, fromManager := io.Pipe()
		toManager, fromChild := io.Pipe()
		go func() { // a child that answers nothing and is gone
			io.Copy(io.Discard, toChild)
		}()
		fromChild.Close()
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		p := fetch.NewProxy(fromManager, toManager, root)
		p.Died = func() string { return why }
		_, _, _, err = p.Manifest(context.Background(), "1.0")
		root.Close()
		fromManager.Close()
		if err == nil {
			t.Fatal("a dead child answered")
		}
		if has := strings.Contains(err.Error(), "it hit the limit"); has != (why != "") {
			t.Errorf("why %q: error %q", why, err)
		}
	}
}
