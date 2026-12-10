//go:build linux

package traffic

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

func shRun(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", args, err, out)
	}
}

// T-TRAFFIC-2: the traffic ring holds only the chosen interface's packets. Between the socket being made
// and bound, another interface carries traffic (a ping with a recognisable payload, both families);
// none of it may be in the ring. The control is the same ping on the chosen interface after the
// bind, which must be there. Needs root, ip and ping: runs in a scratch network namespace.
func TestRingHoldsOnlyTheChosenInterface(t *testing.T) {
	testenv.NeedRoot(t, "for a network namespace")
	for _, p := range []string{"ip", "ping"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("no " + p)
		}
	}
	runtime.LockOSThread() // never unlocked: the thread ends with the test, and the namespace with it
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("cannot make a network namespace:", err)
	}
	// a0 is the chosen interface, b0 the other; each has a peer in a namespace of its own.
	v4 := map[string]string{"a": "192.0.2", "b": "198.51.100"}
	for i, n := range []string{"a", "b"} {
		ns := fmt.Sprintf("trafsrc%s%d", n, os.Getpid())
		shRun(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
		shRun(t, "ip", "link", "add", n+"0", "type", "veth", "peer", "name", n+"1", "netns", ns)
		shRun(t, "ip", "addr", "add", v4[n]+".1/24", "dev", n+"0")
		shRun(t, "ip", "-6", "addr", "add", fmt.Sprintf("2001:db8:%d::1/64", 1+i), "dev", n+"0", "nodad")
		shRun(t, "ip", "link", "set", n+"0", "up")
		shRun(t, "ip", "netns", "exec", ns, "ip", "addr", "add", v4[n]+".2/24", "dev", n+"1")
		shRun(t, "ip", "netns", "exec", ns, "ip", "-6", "addr", "add", fmt.Sprintf("2001:db8:%d::2/64", 1+i), "dev", n+"1", "nodad")
		shRun(t, "ip", "netns", "exec", ns, "ip", "link", "set", n+"1", "up")
		t.Setenv("TRAF_NS_"+n, ns)
	}
	ping := func(n, fill string) {
		ns := os.Getenv("TRAF_NS_" + n)
		shRun(t, "ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "2", "-p", fill, v4[n]+".1")
		shRun(t, "ip", "netns", "exec", ns, "ping", "-6", "-c", "1", "-W", "2", "-p", fill, fmt.Sprintf("2001:db8:%d::1", map[string]int{"a": 1, "b": 2}[n]))
	}
	time.Sleep(time.Second) // addresses and link-local settle
	beforeBind = func() { ping("b", "5a5a5a5a5a5a5a5a") }
	defer func() { beforeBind = nil }()
	src, err := OpenSource(Spec{Interface: "a0"})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	beforeBind = nil
	ping("a", "a5a5a5a5a5a5a5a5")
	var other, chosen bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := src.Poll(func(r Raw) {
			other = other || bytes.Contains(r.Data, bytes.Repeat([]byte{0x5a}, 8))
			chosen = chosen || bytes.Contains(r.Data, bytes.Repeat([]byte{0xa5}, 8))
		}); err != nil {
			t.Fatal(err)
		}
	}
	if !chosen {
		t.Fatal("control: the ping on the chosen interface is not in the ring, so this says nothing")
	}
	if other {
		t.Error("a packet from another interface, sent before the bind, is in the ring")
	}
}
