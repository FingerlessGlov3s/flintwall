package netdev

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"flintwall.org/flintwall/internal/schema"
)

// A failed read of the bridge VLAN table is the row's error, not an empty status. Control: the
// same row with a read that works has its ports.
func TestBridgeVLANStatusSaysAFailedRead(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/bridge/vlan", row(t, o["/interface/bridge/vlan"], "01J00000000000000000000014", map[string]any{"bridge": "br0", "vlan-ids": []any{"20"}, "tagged": []any{"v5"}}))
	})
	r := e.Rows("/interface/bridge/vlan")[0]
	links := map[string]LinkInfo{"br0": {Index: 3, Name: "br0", Kind: "bridge"}, "v5": {Index: 4, Name: "v5", Kind: "vlan", Master: "br0"}}
	sh := &linkListing{bvlOK: true, bvlErr: errors.New("dump interrupted")}
	if st, err := bridgeVLANStatus(r, links, sh); err == nil {
		t.Fatalf("a failed read answers %v with no error", st)
	}
	ok := &linkListing{bvlOK: true, bvl: map[int32][]*nl.BridgeVlanInfo{4: {{Vid: 20}}}}
	st, err := bridgeVLANStatus(r, links, ok)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := st["current-tagged"].([]string); len(got) != 1 || got[0] != "v5:20" {
		t.Errorf("tagged ports: %v", st["current-tagged"])
	}
}

// The keys of a device the kernel returned are cleared in place. Control: the public key and
// the peer's public key are not touched.
func TestClearWGKeysZeroesTheSecrets(t *testing.T) {
	k := func(b byte) wgtypes.Key { var x wgtypes.Key; x[0] = b; return x }
	dev := &wgtypes.Device{PrivateKey: k(1), PublicKey: k(2), Peers: []wgtypes.Peer{{PublicKey: k(3), PresharedKey: k(4)}}}
	clearWGKeys(dev)
	if dev.PrivateKey != (wgtypes.Key{}) || dev.Peers[0].PresharedKey != (wgtypes.Key{}) {
		t.Error("a secret key is left")
	}
	if dev.PublicKey != k(2) || dev.Peers[0].PublicKey != k(3) {
		t.Error("a public key was cleared")
	}
}
