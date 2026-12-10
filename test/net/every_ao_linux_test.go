//go:build linux

package nettest

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"
)

// TestEveryAOKeyRefused is the evidence for the reason the nine /routing/bgp/ao-key fields carry in TestEverySetting
// (A-628): TCP-AO needs CONFIG_TCP_AO in the kernel and the image's linux-lts does not have it, so a commit that
// uses TCP-AO is refused with E-NOT-YET, on a peer's authentication and on a key. The test reads the kernel's own
// build configuration and fails if the kernel has TCP-AO, because then the reason is stale and the keys can be
// read back against a second BIRD. The control: the same peer with TCP-MD5 and a password commits.
func TestEveryAOKeyRefused(t *testing.T) {
	requireBIRD(t)
	cfg := kernelConfig(t)
	if strings.Contains(cfg, "CONFIG_TCP_AO=y") || strings.Contains(cfg, "CONFIG_TCP_AO=m") {
		t.Fatalf("this kernel has TCP-AO (%s): the ao-key reason in every_reasons_linux_test.go is stale; test the keys against a second BIRD", "CONFIG_TCP_AO is set")
	}
	if !strings.Contains(cfg, "# CONFIG_TCP_AO is not set") {
		t.Fatalf("the kernel's configuration does not say CONFIG_TCP_AO is unset, so this test cannot tell why TCP-AO is refused")
	}
	b := newBox(t, "fw")
	b.Start()
	x := b.Begin()
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	x.Add("/routing/filter", obj{"chain": "all", "action": "accept"})
	tmpl := x.Add("/routing/bgp/template", obj{"name": "base", "instance": inst, "in-filter": "all"})
	md5 := x.Add("/routing/bgp/peer", obj{"name": "m", "template": tmpl, "remote-address": bgpFar4, "remote-as": 64500, "authentication": "md5", "password": "lab-md5-key"})
	x.Commit()

	x = b.Begin()
	x.Set("/routing/bgp/peer", md5, obj{"authentication": "ao", "password": nil})
	x.Add("/routing/bgp/ao-key", obj{"peer": md5, "key-id": 1, "secret": "lab-ao-key"})
	rep := x.commitAcked()
	if rep.Status != "rejected" || !strings.Contains(rep.raw, "E-NOT-YET") || !strings.Contains(rep.raw, "CONFIG_TCP_AO") {
		t.Errorf("a TCP-AO peer with a key was %s, not rejected by E-NOT-YET naming CONFIG_TCP_AO: %s", rep.Status, rep.raw)
	}
	// The control: the peer as it was, with MD5, is still applied and BIRD has it.
	e := &bgpEnv{b: b}
	if out := e.birdc("show protocols"); !strings.Contains(out, "bgp_") {
		t.Errorf("the MD5 peer is not in BIRD after the refused commit: %s", out)
	}
}

func kernelConfig(t *testing.T) string {
	t.Helper()
	if raw, err := os.ReadFile("/proc/config.gz"); err == nil {
		if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			b, _ := io.ReadAll(zr)
			return string(b)
		}
	}
	rel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	b, err := os.ReadFile("/boot/config-" + strings.TrimSpace(string(rel)))
	if err != nil {
		t.Fatalf("no kernel configuration to read: %v", err)
	}
	return string(b)
}
