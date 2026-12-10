//go:build linux

package netattach

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Run carries out steps. Steps inside the namespace run on a handle bound to it, so the manager's
// own thread never leaves the host's namespace, except for the moment the namespace is made.
func Run(steps []Step) error {
	var ns netns.NsHandle = -1
	var in *netlink.Handle
	defer func() {
		if in != nil {
			in.Close()
		}
		if ns >= 0 {
			ns.Close()
		}
	}()
	for _, s := range steps {
		var err error
		switch {
		case s.Op == "ns":
			if s.N > 0 {
				ns, err = newOwned(s.Arg, uint32(s.N))
			} else {
				ns, err = newNamed(s.Arg)
			}
			if err == nil {
				in, err = netlink.NewHandleAt(ns)
			}
		case s.Op == "ns-open":
			// An attachment made before: its namespace, by name.
			ns, err = netns.GetFromPath(filepath.Join(NSDir, s.Arg))
			if err == nil {
				in, err = netlink.NewHandleAt(ns)
			}
		case s.Op == "delete-ns":
			err = unbind(filepath.Join(NSDir, s.Arg))
			if err == nil {
				err = unbind(filepath.Join(UserNSDir, s.Arg))
			}
		case s.In:
			if in == nil {
				return fmt.Errorf("%s: no namespace", s)
			}
			err = inside(in, ns, s)
		default:
			err = host(s, ns)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}

// newNamed makes a namespace bound at NSDir/name, from a locked thread that returns to the host's
// namespace before it's unlocked.
func newNamed(name string) (netns.NsHandle, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		return -1, err
	}
	defer orig.Close()
	var h netns.NsHandle
	if NSDir == "/run/netns" {
		h, err = netns.NewNamed(name)
	} else {
		// A directory of the core's own (a lab pair): the library binds only below /run/netns.
		h, err = newBoundAt(NSDir, name)
	}
	if serr := netns.Set(orig); serr != nil {
		// A thread left in the container's namespace must never run anything else.
		panic("can't return to the host's network namespace: " + serr.Error())
	}
	return h, err
}

// newBoundAt makes a network namespace on the current (locked) thread and binds it at dir/name.
func newBoundAt(dir, name string) (netns.NsHandle, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return -1, err
	}
	h, err := netns.New()
	if err != nil {
		return -1, err
	}
	at := filepath.Join(dir, name)
	f, err := os.OpenFile(at, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o444)
	if err != nil {
		h.Close()
		return -1, err
	}
	f.Close()
	if err := unix.Mount("/proc/thread-self/ns/net", at, "", unix.MS_BIND, ""); err != nil {
		os.Remove(at)
		h.Close()
		return -1, fmt.Errorf("binding %s: %w", at, err)
	}
	return h, nil
}

// unbind removes a namespace's binding, if there is one.
func unbind(p string) error {
	err := unix.Unmount(p, unix.MNT_DETACH)
	if err == nil || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
		err = os.Remove(p)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// newOwned makes a network namespace inside a new user namespace mapping 0-65535 to the
// container's range, binds both, and returns the network one. A short-lived child is cloned into
// both with the mappings written before it runs anything (as Go's os/exec does), its namespaces
// are bound, and it's ended. setgroups stays allowed, as crun sets the container's groups.
func newOwned(name string, base uint32) (netns.NsHandle, error) {
	if err := os.MkdirAll(UserNSDir, 0o700); err != nil {
		return -1, err
	}
	if err := os.MkdirAll(NSDir, 0o755); err != nil {
		return -1, err
	}
	m := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(base), Size: 65536}}
	cmd := exec.Command("/bin/sleep", "30")
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: m, GidMappings: m, GidMappingsEnableSetgroups: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return -1, fmt.Errorf("a user namespace for %s: %w", name, err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pid := strconv.Itoa(cmd.Process.Pid)
	for _, b := range []struct{ kind, at string }{{"user", filepath.Join(UserNSDir, name)}, {"net", filepath.Join(NSDir, name)}} {
		f, err := os.OpenFile(b.at, os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o444)
		if err != nil {
			return -1, err
		}
		f.Close()
		if err := unix.Mount(filepath.Join("/proc", pid, "ns", b.kind), b.at, "", unix.MS_BIND, ""); err != nil {
			os.Remove(b.at)
			return -1, fmt.Errorf("binding %s: %w", b.at, err)
		}
	}
	return netns.GetFromPath(filepath.Join(NSDir, name))
}

// flushNeigh deletes the entries of a bridge's neighbour table that have a MAC (s.Arg) or an address
// (s.Addr), both families. A bridge that is gone has none.
func flushNeigh(s Step) error {
	br, err := netlink.LinkByName(s.Link)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			return nil
		}
		return err
	}
	list, err := netlink.NeighList(br.Attrs().Index, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for _, n := range list {
		byMAC := s.Arg != "" && n.HardwareAddr.String() == strings.ToLower(s.Arg)
		byAddr := s.Addr.IsValid() && n.IP.Equal(net.IP(s.Addr.Addr().AsSlice()))
		if !byMAC && !byAddr {
			continue
		}
		if err := netlink.NeighDel(&n); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}

func host(s Step, ns netns.NsHandle) error {
	if s.Op == "flush-neigh" {
		return flushNeigh(s)
	}
	if s.Op == "veth" {
		v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: s.Link, MTU: s.N}, PeerName: s.Arg}
		return netlink.LinkAdd(v)
	}
	l, err := netlink.LinkByName(s.Link)
	if s.Op == "delete" {
		if err != nil {
			var nf netlink.LinkNotFoundError
			if errors.As(err, &nf) {
				return nil
			}
			return err
		}
		return netlink.LinkDel(l)
	}
	if err != nil {
		return err
	}
	switch s.Op {
	case "alias":
		return netlink.LinkSetAlias(l, s.Arg)
	case "master":
		br, err := netlink.LinkByName(s.Arg)
		if err != nil {
			return err
		}
		return netlink.LinkSetMaster(l, br)
	case "isolated":
		return netlink.LinkSetIsolated(l, s.Arg == "true")
	case "vlan":
		// The port's default VLAN 1 goes, so it's in the one VLAN only.
		if err := netlink.BridgeVlanDel(l, 1, true, true, false, true); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return netlink.BridgeVlanAdd(l, uint16(s.N), true, true, false, true)
	case "move":
		return netlink.LinkSetNsFd(l, int(ns))
	case "up":
		return netlink.LinkSetUp(l)
	}
	return fmt.Errorf("unknown host step %s", s.Op)
}

func inside(h *netlink.Handle, ns netns.NsHandle, s Step) error {
	if s.Op == "sysctl" {
		return nsSysctl(ns, s.Arg)
	}
	l, err := h.LinkByName(s.Link)
	if err != nil {
		return err
	}
	switch s.Op {
	case "rename":
		return h.LinkSetName(l, s.Arg)
	case "mac":
		mac, err := net.ParseMAC(s.Arg)
		if err != nil {
			return err
		}
		return h.LinkSetHardwareAddr(l, mac)
	case "up":
		return h.LinkSetUp(l)
	case "addr":
		return h.AddrReplace(l, &netlink.Addr{IPNet: &net.IPNet{IP: s.Addr.Addr().AsSlice(), Mask: net.CIDRMask(s.Addr.Bits(), s.Addr.Addr().BitLen())}})
	case "route":
		dst := &net.IPNet{IP: s.Addr.Addr().AsSlice(), Mask: net.CIDRMask(0, s.Addr.Addr().BitLen())}
		return h.RouteReplace(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Gw: s.Via.AsSlice()})
	}
	return fmt.Errorf("unknown step %s", s.Op)
}

// nsSysctl writes a sysctl inside the namespace: the net sysctls are the opening thread's
// namespace's, so a locked thread joins it to open the file, and returns before it's unlocked.
func nsSysctl(ns netns.NsHandle, kv string) error {
	k, v, ok := strings.Cut(kv, "=")
	if !ok || !strings.HasPrefix(k, "net.ipv6.conf.eth0.") {
		return fmt.Errorf("sysctl %q isn't one set here", kv)
	}
	if _, err := strconv.Atoi(v); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		return err
	}
	defer orig.Close()
	if err := netns.Set(ns); err != nil {
		return err
	}
	werr := os.WriteFile(filepath.Join(sysctlRoot, strings.ReplaceAll(k, ".", "/")), []byte(v), 0o644)
	if err := netns.Set(orig); err != nil {
		panic("can't return to the host's network namespace: " + err.Error())
	}
	return werr
}

const sysctlRoot = "/proc/sys"

// WaitUsable returns once every IPv6 address on the container's eth0 has finished duplicate address
// detection, and an error when one failed it or one is still tentative after d. A tentative address
// answers no neighbour solicitation and can't be bound, so a container that is reported running
// with one is not reachable on it and a service that binds it at start fails. The host end comes
// up last (Plan), and the container's detection only begins then, between one and two seconds.
func WaitUsable(id string, d time.Duration) error {
	ns, err := netns.GetFromPath(filepath.Join(NSDir, NSName(id)))
	if err != nil {
		return err
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	l, err := h.LinkByName("eth0")
	if err != nil {
		return err
	}
	return waitUsable(func() ([]v6Addr, error) {
		addrs, err := h.AddrList(l, netlink.FAMILY_V6)
		out := make([]v6Addr, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, v6Addr{IP: a.IP, Flags: a.Flags})
		}
		return out, err
	}, d, time.Now, time.Sleep)
}
