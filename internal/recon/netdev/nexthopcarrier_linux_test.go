//go:build linux

package netdev

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testenv"
)

// inNetns moves the test's thread into a network namespace of its own, so the kernel it writes to
// is a scratch one. It needs root, and skips without it.
func inNetns(t *testing.T) {
	t.Helper()
	testenv.NeedRoot(t, "for a network namespace")
	runtime.LockOSThread() // never unlocked: the thread ends with the test, and the namespace with it
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("cannot make a network namespace:", err)
	}
}

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// kernelNexthopIDs is what `ip nexthop` lists, read with iproute2, not with the code under test.
func kernelNexthopIDs(t *testing.T) map[int][]int {
	t.Helper()
	var list []struct {
		ID    int `json:"id"`
		Group []struct {
			ID int `json:"id"`
		} `json:"group"`
	}
	out := sh(t, "ip", "-j", "nexthop", "show")
	if strings.TrimSpace(out) != "" {
		if err := json.Unmarshal([]byte(out), &list); err != nil {
			t.Fatalf("ip -j nexthop: %v: %s", err, out)
		}
	}
	got := map[int][]int{}
	for _, n := range list {
		var m []int
		for _, g := range n.Group {
			m = append(m, g.ID)
		}
		got[n.ID] = m
	}
	return got
}

func waitCarrier(t *testing.T, dev string, want bool) {
	t.Helper()
	// Read with iproute2: sysfs shows the namespace it was mounted in, not this thread's.
	for i := 0; i < 200; i++ {
		var l []struct {
			Flags []string `json:"flags"`
		}
		if err := json.Unmarshal([]byte(sh(t, "ip", "-j", "link", "show", "dev", dev)), &l); err == nil && len(l) == 1 && slices.Contains(l[0].Flags, "LOWER_UP") == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s's carrier never went to %v", dev, want)
}

// A port that loses carrier, with its admin state still up, takes its nexthops out of the
// kernel, which then refuses to make one there. A pass has to take that as it takes an interface
// that's down: no write, no error, and the nexthop and its groups back when the carrier is. The
// control is the same pass with the carrier there. IPv4 on eth1, IPv6 on eth2.
func TestNexthopOnAPortWithNoCarrier(t *testing.T) {
	inNetns(t)
	for _, c := range [][]string{
		{"ip", "link", "add", "eth1", "type", "veth", "peer", "name", "eth1p"},
		{"ip", "link", "add", "eth2", "type", "veth", "peer", "name", "eth2p"},
		{"ip", "addr", "add", "192.0.2.10/24", "dev", "eth1"},
		{"ip", "addr", "add", "2001:db8::10/64", "dev", "eth2", "nodad"},
		{"ip", "link", "set", "eth1", "up"}, {"ip", "link", "set", "eth1p", "up"},
		{"ip", "link", "set", "eth2", "up"}, {"ip", "link", "set", "eth2p", "up"},
	} {
		sh(t, c...)
	}
	waitCarrier(t, "eth1", true)
	waitCarrier(t, "eth2", true)
	set, err := New(Options{Root: t.TempDir(), IprouteDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s := &Nexthops{k: set.Kernel}
	d := nhDesired(t, nhEffective(t, nil))
	pass := func(why string) []recon.Op {
		t.Helper()
		a, err := s.Actual(bg())
		if err != nil {
			t.Fatalf("%s: reading: %v", why, err)
		}
		ops := s.Plan(d, a)
		if err := s.Apply(bg(), ops); err != nil {
			t.Fatalf("%s: the pass failed, which skips every withdrawal after it: %v (plan: %s)", why, err, opsOf(ops))
		}
		return ops
	}
	all := map[int][]int{1000: nil, 1001: nil, 1002: {1000, 1001}, 1003: {1000}}

	// The control: with carrier, all four go in, and a second pass has nothing to do.
	pass("with carrier")
	if got := kernelNexthopIDs(t); !mapsEqualInts(got, all) {
		t.Fatalf("with carrier: the kernel has %v, want %v", got, all)
	}
	if ops := pass("again"); len(ops) != 0 {
		t.Errorf("nothing changed, and the plan is %s", opsOf(ops))
	}

	// IPv4: eth1 loses carrier and stays admin up. The kernel takes a out, out of g, and r with it.
	sh(t, "ip", "link", "set", "eth1p", "down")
	waitCarrier(t, "eth1", false)
	if got := kernelNexthopIDs(t); !mapsEqualInts(got, map[int][]int{1001: nil, 1002: {1001}}) {
		t.Fatalf("the kernel's own behaviour changed, so this test means nothing: after eth1's carrier went, %v", got)
	}
	// The kernel's refusal, which is why a create can't be planned: the reason for the test.
	if out, err := exec.Command("ip", "nexthop", "add", "id", "1500", "via", "192.0.2.254", "dev", "eth1").CombinedOutput(); err == nil {
		t.Fatalf("the kernel took a nexthop on a port with no carrier, so the premise is gone: %s", out)
	}
	if ops := pass("eth1 with no carrier"); len(ops) != 0 {
		t.Errorf("eth1 has no carrier, so a can't go in and g is all it can be, and the plan is %s", opsOf(ops))
	}
	e := nhEffective(t, nil)
	for id, want := range map[string]string{idNHa: "no-carrier", idNHb: ""} {
		r, _ := e.Row("/routing/nexthop", id)
		st, err := s.Status(bg(), r)
		if err != nil || st["inactive-reason"] != want {
			t.Errorf("status of %s: %v, %v, want inactive-reason %q", r.Get("name").Str(), st, err, want)
		}
	}
	a, _ := s.Actual(bg())
	for _, dr := range verifyNexthops(d, a.(*NexthopsActual)) {
		if dr.MustHold {
			t.Errorf("a nexthop waiting for its carrier would undo a commit: %+v", dr)
		}
		if strings.Contains(dr.Object, "nexthop a ") && dr.Got != "no-carrier" {
			t.Errorf("a's reason: %+v", dr)
		}
	}

	// IPv6: eth2 too. Every member is gone, and so is the group.
	sh(t, "ip", "link", "set", "eth2p", "down")
	waitCarrier(t, "eth2", false)
	if got := kernelNexthopIDs(t); len(got) != 0 {
		t.Fatalf("with no carrier on either: %v", got)
	}
	if ops := pass("no carrier on either"); len(ops) != 0 {
		t.Errorf("no carrier anywhere, and the plan is %s", opsOf(ops))
	}

	// The carriers come back, and so does everything, with no commit.
	sh(t, "ip", "link", "set", "eth1p", "up")
	sh(t, "ip", "link", "set", "eth2p", "up")
	waitCarrier(t, "eth1", true)
	waitCarrier(t, "eth2", true)
	pass("carrier back")
	if got := kernelNexthopIDs(t); !mapsEqualInts(got, all) {
		t.Errorf("with the carriers back: %v, want %v", got, all)
	}
}

// A member made again (a family change, which the kernel can't make in place) is deleted
// first, and the kernel takes it out of every group and deletes a group it leaves empty. The plan
// has to put both back in the same pass, or Verify finds the group gone and undoes the commit.
// The control is a change made in place, a gateway, which leaves the groups alone.
func TestRemakingAMemberKeepsItsGroups(t *testing.T) {
	inNetns(t)
	for _, c := range [][]string{
		{"ip", "link", "add", "eth1", "type", "veth", "peer", "name", "eth1p"},
		{"ip", "link", "add", "eth2", "type", "veth", "peer", "name", "eth2p"},
		{"ip", "addr", "add", "192.0.2.10/24", "dev", "eth1"},
		{"ip", "addr", "add", "2001:db8:1::10/64", "dev", "eth1", "nodad"},
		{"ip", "addr", "add", "2001:db8::10/64", "dev", "eth2", "nodad"},
		{"ip", "link", "set", "eth1", "up"}, {"ip", "link", "set", "eth1p", "up"},
		{"ip", "link", "set", "eth2", "up"}, {"ip", "link", "set", "eth2p", "up"},
	} {
		sh(t, c...)
	}
	waitCarrier(t, "eth1", true)
	waitCarrier(t, "eth2", true)
	set, err := New(Options{Root: t.TempDir(), IprouteDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s := &Nexthops{k: set.Kernel}
	all := map[int][]int{1000: nil, 1001: nil, 1002: {1000, 1001}, 1003: {1000}}
	commit := func(why string, d *NexthopsDesired) {
		t.Helper()
		a, err := s.Actual(bg())
		if err != nil {
			t.Fatal(err)
		}
		ops := s.Plan(d, a)
		if err := s.Apply(bg(), ops); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		for _, dr := range s.Verify(bg(), d) {
			if dr.MustHold {
				t.Errorf("%s: Verify would undo the commit: %+v (plan: %s)", why, dr, opsOf(ops))
			}
		}
		if got := kernelNexthopIDs(t); !mapsEqualInts(got, all) {
			t.Errorf("%s: the kernel has %v, want %v", why, got, all)
		}
	}
	commit("the start", nhDesired(t, nhEffective(t, nil)))
	commit("a gateway, in place", nhDesired(t, nhEffective(t, map[string]map[string]any{idNHa: {"gateway": "192.0.2.2"}})))
	commit("a into IPv6, made again", nhDesired(t, nhEffective(t, map[string]map[string]any{idNHa: {"gateway": "2001:db8:1::1"}})))
}

// EINVAL to a dump with the statistics flag is a kernel that doesn't know the flag, asked
// again without it, not one with no nexthops; the same with no flag, and EOPNOTSUPP, is that.
func TestNexthopDumpFallback(t *testing.T) {
	wrap := func(e error) error { return fmt.Errorf("netlink: %w", e) }
	for _, c := range []struct {
		err   error
		stats bool
		want  string
	}{
		{wrap(unix.EINVAL), true, "without-stats"},
		{wrap(unix.EINVAL), false, "none"},
		{wrap(unix.EOPNOTSUPP), true, "none"},
		{wrap(unix.EOPNOTSUPP), false, "none"},
		{wrap(unix.EPERM), true, ""}, // the control: anything else is an error
		{wrap(unix.ENOBUFS), false, ""},
	} {
		if got := dumpFallback(c.err, c.stats); got != c.want {
			t.Errorf("%v with stats %v: %q, want %q", c.err, c.stats, got, c.want)
		}
	}
}

func mapsEqualInts(a, b map[int][]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w, ok := b[k]
		if !ok {
			return false
		}
		x, y := slices.Clone(v), slices.Clone(w)
		slices.Sort(x)
		slices.Sort(y)
		if !slices.Equal(x, y) {
			return false
		}
	}
	return true
}
