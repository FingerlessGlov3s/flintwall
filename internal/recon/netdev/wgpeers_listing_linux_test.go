package netdev

import (
	"fmt"
	"net"
	"os/exec"
	"reflect"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"flintwall.org/flintwall/internal/schema"
)

// A listing of peer rows dumps the tunnel once, not once for each peer, and each row's status is
// what the row asked alone says, an IPv4 and an IPv6 allowed address among them. A kernel test: root,
// wireguard, a namespace of its own. The dump of 500 peers measured about 1 ms, so 500 rows paid
// about half a second; the count of dumps is what is asserted.
func TestPeerListingDumpsTheTunnelOnce(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	if out, err := exec.Command("ip", "link", "add", "wgl0", "type", "wireguard").CombinedOutput(); err != nil {
		t.Skipf("no wireguard: %v %s", err, out)
	}
	var keys []wgtypes.Key
	var cfg wgtypes.Config
	const n = 12
	for i := 0; i < n; i++ {
		priv, _ := wgtypes.GeneratePrivateKey()
		keys = append(keys, priv.PublicKey())
		_, v4, _ := net.ParseCIDR(fmt.Sprintf("10.9.%d.1/32", i))
		_, v6, _ := net.ParseCIDR(fmt.Sprintf("2001:db8:9:%x::1/128", i))
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: priv.PublicKey(), AllowedIPs: []net.IPNet{*v4, *v6}})
	}
	c, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ConfigureDevice("wgl0", cfg); err != nil {
		t.Fatal(err)
	}
	c.Close()
	lk, _, _ := fakeSubsystems(t)
	if err := lk.k.update(func(st *record) { st.WG["01J0000000000000000000WG01"] = WGApplied{Name: "wgl0"} }); err != nil {
		t.Fatal(err)
	}
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		for i, k := range keys {
			b.Put("/interface/wireguard/peer", row(t, o["/interface/wireguard/peer"], fmt.Sprintf("01J000000000000000000000%02d", i),
				map[string]any{"interface": "01J0000000000000000000WG01", "public-key": k.String(), "allowed-address": []any{fmt.Sprintf("10.9.%d.1/32", i), fmt.Sprintf("2001:db8:9:%x::1/128", i)}}))
		}
	})
	rows := e.Rows("/interface/wireguard/peer")
	if len(rows) != n {
		t.Fatalf("%d rows", len(rows))
	}
	before := statusReads.wgDumps.Load()
	t0 := time.Now()
	got := lk.StatusRows(t.Context(), "/interface/wireguard/peer", rows)
	listing := time.Since(t0)
	if d := statusReads.wgDumps.Load() - before; d != 1 {
		t.Errorf("the listing dumped the tunnel %d times, want 1", d)
	}
	before = statusReads.wgDumps.Load()
	for i, r := range rows {
		want, err := lk.Status(t.Context(), r)
		if err != nil || got[i].Err != nil {
			t.Fatalf("row %d: %v %v", i, err, got[i].Err)
		}
		for _, m := range []map[string]any{want, got[i].Status} {
			delete(m, "rate-history") // sampled afresh by each read
		}
		if !reflect.DeepEqual(want, got[i].Status) {
			t.Errorf("row %d: listing %v, alone %v", i, got[i].Status, want)
		}
		if aa, _ := want["allowed-address"].([]string); len(aa) != 2 {
			t.Errorf("row %d: allowed addresses %v, want an IPv4 and an IPv6 one", i, aa)
		}
	}
	if d := statusReads.wgDumps.Load() - before; d != n {
		t.Errorf("the rows one at a time dumped the tunnel %d times, want %d", d, n)
	}
	t.Logf("a listing of %d peers: %v", n, listing)
}
