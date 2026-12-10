//go:build linux

package netdev

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

// T-PRIV-1: the ethtool ioctls for private flags, against the kernel's own listing. For every port
// on the machine, the names and states ioctlPriv reads are what `ethtool --show-priv-flags` prints,
// which goes by netlink, an independent path. A port with no private flags gives none from both
// (the control for the comparison being empty). On a port that has some, writing back the word it
// has is taken by the driver, which shows the ioctl's layout is the kernel's: a wrong layout would be
// refused or would write a different word. Needs root, and skips where no port has flags.
func TestPrivFlagsIoctlAgainstEthtool(t *testing.T) {
	testenv.NeedRoot(t, "root is needed")
	if _, err := exec.LookPath("ethtool"); err != nil {
		t.Skip("needs ethtool as the oracle")
	}
	ports, _ := os.ReadDir("/sys/class/net")
	with, without := 0, 0
	for _, p := range ports {
		name := p.Name()
		if _, err := os.Stat("/sys/class/net/" + name + "/device"); err != nil {
			continue // not a NIC
		}
		var e EthInfo
		e.Knobs = map[string]string{}
		readPriv(ioctlPriv(name), &e)
		if e.PrivErr != "" {
			t.Errorf("%s: reading the flags: %s", name, e.PrivErr)
			continue
		}
		var want []string
		if out, err := exec.Command("ethtool", "--show-priv-flags", name).CombinedOutput(); err == nil {
			for _, l := range strings.Split(string(out), "\n")[1:] {
				if n, v, ok := strings.Cut(strings.TrimSpace(l), ": "); ok {
					want = append(want, n+"="+v)
				}
			}
		}
		got := privStatus(e)
		if !slices.Equal(got, want) && !(len(got) == 0 && len(want) == 0) {
			t.Errorf("%s: ioctl read %v, ethtool says %v", name, got, want)
		}
		if len(want) == 0 {
			without++
			continue
		}
		with++
		cur, err := ioctlPriv(name).get()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := ioctlPriv(name).set(cur); err != nil {
			t.Errorf("%s: writing back the word the port has: %v", name, err)
		}
		if after, _ := ioctlPriv(name).get(); after != cur {
			t.Errorf("%s: the word moved from %b to %b on writing it back", name, cur, after)
		}
	}
	t.Logf("%d ports with private flags, %d without", with, without)
	if with == 0 {
		t.Skip("no port here has private flags, so the ioctl's layout is unproven by this run")
	}
}
