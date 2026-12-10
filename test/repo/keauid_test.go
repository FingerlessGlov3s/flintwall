package repotest

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
)

// A daemon that answers the network must not run as a helper user, whose output chain drops all it
// sends: Kea run as uid 107 (the pairing helper's) on the net VMs counted every DHCPv6 Solicit and
// answered none (A-5651). Two things hold that: the image's pinned package accounts in
// image/build/build-rootfs.sh give no network daemon a helper's uid, and the net harness runs Kea as
// the image's kea account by number, not as whatever the lab VM numbers its own.

// pinnedLoop finds the `for want in name:uid:gid ...` list of build-rootfs.sh, which pinnedAccounts reads.
var pinnedLoop = regexp.MustCompile(`(?m)^\s*for want in ([a-z0-9: ]+); do$`)

func pinnedAccounts(script string) map[string][2]string {
	m := pinnedLoop.FindStringSubmatch(script)
	if m == nil {
		return nil
	}
	out := map[string][2]string{}
	for _, w := range strings.Fields(m[1]) {
		f := strings.Split(w, ":")
		if len(f) == 3 {
			out[f[0]] = [2]string{f[1], f[2]}
		}
	}
	return out
}

// helperClash names the pinned accounts, other than the helpers' own, whose uid is a helper's.
func helperClash(pinned map[string][2]string, own map[string]bool) []string {
	var bad []string
	for name, ids := range pinned {
		if own[name] {
			continue
		}
		for _, h := range nft.HelperUsers {
			if ids[0] == strconv.Itoa(h.UID) {
				bad = append(bad, name+" has uid "+ids[0]+", the "+h.Name+" helper's")
			}
		}
	}
	return bad
}

// helperAccounts are the pinned accounts that are helpers themselves.
var helperAccounts = map[string]bool{"usbmux": true}

func TestNetHarnessRunsKeaAsTheImage(t *testing.T) {
	pinned := pinnedAccounts(readRepo(t, "image", "build", "build-rootfs.sh"))
	if len(pinned) == 0 || pinned["kea"] == [2]string{} {
		t.Fatal("the pinned account list in build-rootfs.sh isn't where this test looks for it, or has no kea")
	}
	for _, b := range helperClash(pinned, helperAccounts) {
		t.Errorf("build-rootfs.sh: %s, so the firewall would drop what it sends", b)
	}
	harness := readRepo(t, "test", "net", "harness_linux_test.go")
	want := `const keaUser = "` + pinned["kea"][0] + ":" + pinned["kea"][1] + `"`
	if !strings.Contains(harness, want) {
		t.Errorf("test/net/harness_linux_test.go does not have %s, the image's kea account", want)
	}
	if !strings.Contains(harness, `"--kea-user", keaUser`) {
		t.Error("test/net/harness_linux_test.go does not pass --kea-user keaUser to its boxes")
	}
}

// The check can fail: a network daemon pinned at a helper's uid is named, the helper's own account
// and a free uid are not.
func TestNetHarnessKeaCheckCanFail(t *testing.T) {
	p := pinnedAccounts("\tfor want in chrony:101:102 kea:107:108 usbmux:107:20 radvd:104:105; do\n")
	if len(p) != 4 {
		t.Fatalf("parsed %v", p)
	}
	bad := helperClash(p, helperAccounts)
	if len(bad) != 1 || !strings.HasPrefix(bad[0], "kea has uid 107, the pairing helper's") {
		t.Errorf("a kea account at the pairing helper's uid: %v", bad)
	}
	if bad := helperClash(map[string][2]string{"kea": {"103", "104"}}, helperAccounts); len(bad) != 0 {
		t.Errorf("kea at 103: %v", bad)
	}
}
