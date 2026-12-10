//go:build linux

package qos

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

// ownNetns moves this test's thread into a network namespace of its own, so devices made here are
// gone with it. The thread is never unlocked, so Go ends it with the goroutine and no other test
// runs in that namespace. It skips without the privilege.
func ownNetns(t *testing.T) {
	t.Helper()
	testenv.NeedRoot(t, "for a network namespace")
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("cannot make a network namespace:", err)
	}
}

// MakeIFB takes over only an IFB that is nobody else's, and DelLink removes only ours.
func TestMakeIFBOwnership(t *testing.T) {
	ownNetns(t)
	add := func(l netlink.Link, alias string) {
		t.Helper()
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		if alias != "" {
			if err := netlink.LinkSetAlias(l, alias); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func(name string) netlink.Link {
		t.Helper()
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("%s is gone: %v", name, err)
		}
		return l
	}

	// The control: a name nobody has is made as an IFB, ours, and up.
	idx, err := MakeIFB("ifbn0", IFBAlias+"eth1")
	if err != nil {
		t.Fatal(err)
	}
	l := read("ifbn0")
	if l.Type() != "ifb" || l.Attrs().Alias != IFBAlias+"eth1" || l.Attrs().Index != idx || l.Attrs().Flags&unix.IFF_UP == 0 {
		t.Errorf("a new IFB: type %s alias %q up %v", l.Type(), l.Attrs().Alias, l.Attrs().Flags&unix.IFF_UP != 0)
	}
	// Making it again changes nothing, and our own stale one is taken over (alias of another row).
	if _, err := MakeIFB("ifbn0", IFBAlias+"eth1"); err != nil {
		t.Errorf("our own IFB again: %v", err)
	}
	// An IFB with no alias at all, as one left between the make and the alias, is ours to finish.
	add(&netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: "ifbn1"}}, "")
	if _, err := MakeIFB("ifbn1", IFBAlias+"eth2"); err != nil {
		t.Errorf("an IFB with no alias: %v", err)
	}
	if got := read("ifbn1").Attrs().Alias; got != IFBAlias+"eth2" {
		t.Errorf("its alias is %q", got)
	}

	// A device that isn't an IFB is refused, and left as it was.
	add(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dum0"}}, "someone else's")
	if _, err := MakeIFB("dum0", IFBAlias+"eth1"); err == nil {
		t.Error("a dummy device was adopted as an IFB")
	}
	if got := read("dum0").Attrs().Alias; got != "someone else's" {
		t.Errorf("the dummy's alias was rewritten to %q", got)
	}
	// An IFB that belongs to someone else is refused too.
	add(&netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: "ifbn2"}}, "container uplink")
	if _, err := MakeIFB("ifbn2", IFBAlias+"eth1"); err == nil {
		t.Error("another owner's IFB was adopted")
	}
	if got := read("ifbn2").Attrs().Alias; got != "container uplink" {
		t.Errorf("its alias was rewritten to %q", got)
	}

	// DelLink removes ours, and nothing else.
	for _, name := range []string{"dum0", "ifbn2"} {
		if err := DelLink(name); err == nil || !strings.Contains(err.Error(), "not ours") {
			t.Errorf("DelLink(%s) = %v, wanted a refusal", name, err)
		}
		read(name)
	}
	if err := DelLink("ifbn0"); err != nil {
		t.Error(err)
	}
	if _, err := netlink.LinkByName("ifbn0"); err == nil {
		t.Error("our IFB is still there")
	}
	// A device that is already gone is not an error: the row's aim is met.
	if err := DelLink("ifbn0"); err != nil {
		t.Errorf("deleting a missing device: %v", err)
	}
}
