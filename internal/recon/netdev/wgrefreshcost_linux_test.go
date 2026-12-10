//go:build linux

package netdev

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// What one due hostname peer costs today (a link dump and a WireGuard dump), and what a
// whole pass costs read once. Needs a namespace of its own with WireGuard, so it runs under
// `unshare -Urn` on a built test binary, when FLINTWALL_WG_TUNNELS is set:
//
//	FLINTWALL_WG_TUNNELS=300 unshare -Urn ./netdev.test -test.run TestWGRefreshReadCost -test.v
func TestWGRefreshReadCost(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("FLINTWALL_WG_TUNNELS"))
	if n == 0 {
		t.Skip("FLINTWALL_WG_TUNNELS is not set")
	}
	c, err := wgctrl.New()
	if err != nil {
		t.Skipf("no WireGuard here: %v", err)
	}
	defer c.Close()
	const peers = 3
	t0 := time.Now()
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("wg%d", i)
		if out, err := exec.Command("ip", "link", "add", name, "type", "wireguard").CombinedOutput(); err != nil {
			t.Skipf("ip link add: %v: %s", err, out)
		}
		key, _ := wgtypes.GeneratePrivateKey()
		var ps []wgtypes.PeerConfig
		for p := 0; p < peers; p++ {
			pk, _ := wgtypes.GeneratePrivateKey()
			ps = append(ps, wgtypes.PeerConfig{PublicKey: pk.PublicKey(), Endpoint: &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 51820 + p},
				AllowedIPs: []net.IPNet{{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(24, 32)}}, ReplaceAllowedIPs: true})
		}
		if err := c.ConfigureDevice(name, wgtypes.Config{PrivateKey: &key, Peers: ps}); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d tunnels of %d peers made in %v", n, peers, time.Since(t0).Round(time.Millisecond))
	set, err := New(Options{Root: t.TempDir(), IprouteDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	read := func() {
		links, err := readLinks()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := set.Kernel.readWG(links); err != nil {
			t.Fatal(err)
		}
	}
	read()
	t1 := time.Now()
	const reps = 5
	for i := 0; i < reps; i++ {
		read()
	}
	one := time.Since(t1) / reps
	t.Logf("one read (links + WireGuard): %v; all %d peers due, one read each: %v; read once: %v", one.Round(time.Microsecond), n*peers, (one * time.Duration(n*peers)).Round(time.Millisecond), one.Round(time.Microsecond))
}
