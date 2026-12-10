package iface

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// validatePeer compares each peer with its tunnel's others from an index built once per config
// The problems must be what comparing every pair gives, counted: E-WG-DUP once per other
// peer with the key, E-WG-ALLOWED once per other peer's equal entry, W-WG-OVERLAP once per nesting
// pair of prefixes. IPv4 and IPv6. Controls: a peer on another tunnel with the same key and
// addresses, and a peer with nothing in common.
func TestPeerChecksMatchPairwise(t *testing.T) {
	r := reg(t)
	b := schema.EmptyConfig().Edit()
	n := 0
	put := func(path string, f map[string]any) schema.Row {
		n++
		row := schema.NewRow(fmt.Sprintf("01J%023d", n), "")
		for k, v := range f {
			val, err := r.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
		return row
	}
	key := func(i int) string {
		s := sha256.Sum256([]byte{byte(i)})
		return base64.StdEncoding.EncodeToString(s[:])
	}
	wg0 := put(WireGuard.Path, map[string]any{"name": "wg0"})
	wg1 := put(WireGuard.Path, map[string]any{"name": "wg1"})
	peer := func(tun schema.Row, k int, addrs ...any) {
		put(WireGuardPeer.Path, map[string]any{"interface": tun.ID, "public-key": key(k), "allowed-address": addrs})
	}
	peer(wg0, 1, "10.0.0.1/32", "2001:db8::1/128")
	peer(wg0, 1, "10.0.0.1/32", "2001:db8::1/128") // same key and both addresses
	peer(wg0, 2, "10.0.0.0/24", "2001:db8::/64")   // holds both of the above
	peer(wg0, 3, "10.0.1.1/32", "2001:db8:1::1/128")
	peer(wg1, 1, "10.0.0.1/32", "2001:db8::1/128") // another tunnel
	c := b.Done()

	type pk struct{ id, code string }
	want := map[pk]int{}
	peers := c.Rows(WireGuardPeer.Path)
	pfx := func(row schema.Row) []netip.Prefix {
		var out []netip.Prefix
		for _, it := range row.Get("allowed-address").Items() {
			out = append(out, netip.MustParsePrefix(it.Str()))
		}
		return out
	}
	for _, p := range peers {
		for _, o := range peers {
			if o.ID == p.ID || o.Get("interface") != p.Get("interface") {
				continue
			}
			if o.Get("public-key") == p.Get("public-key") {
				want[pk{p.ID, "E-WG-DUP"}]++
			}
			for _, a := range pfx(o) {
				for _, b := range pfx(p) {
					if a == b {
						want[pk{p.ID, "E-WG-ALLOWED"}]++
					} else if a.Overlaps(b) {
						want[pk{p.ID, "W-WG-OVERLAP"}]++
					}
				}
			}
		}
	}
	got := map[pk]int{}
	for _, p := range schema.ValidateRows(r, c) {
		if p.Code == "E-WG-DUP" || p.Code == "E-WG-ALLOWED" || p.Code == "W-WG-OVERLAP" {
			got[pk{p.ID, p.Code}]++
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("problems %v, want %v", got, want)
	}
	// The expectation has each kind, and nothing for the other tunnel's peer or the unrelated one.
	if want[pk{peers[0].ID, "E-WG-DUP"}] != 1 || want[pk{peers[0].ID, "E-WG-ALLOWED"}] != 2 || want[pk{peers[2].ID, "W-WG-OVERLAP"}] != 4 {
		t.Fatalf("the expectation is wrong: %v", want)
	}
	for _, id := range []string{peers[3].ID, peers[4].ID} {
		for _, code := range []string{"E-WG-DUP", "E-WG-ALLOWED", "W-WG-OVERLAP"} {
			if want[pk{id, code}] != 0 {
				t.Fatalf("a control has %s", code)
			}
		}
	}
}
