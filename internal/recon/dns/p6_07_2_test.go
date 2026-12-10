package dns

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// poolEff is a view on a zone numbered from a pool (host part hostLAN) and sending from an
// interface numbered from a pool (host part hostOut), with a static IPv4 address on each as the control
// when v4 is set.
func poolViewEff(t *testing.T, hostLAN, hostOut string, v4 bool) (*schema.Effective, []schema.RowKey) {
	rows := map[string][]map[string]any{
		dnss.Path:        {{"servers": []string{"192.0.2.53"}}},
		"/firewall/zone": {{"name": "lan", "interfaces": []string{"lan0"}}},
		dnss.ViewPath:    {{"name": "v", "zone": "lan", "outgoing-interface": "out0", "servers": []string{"2001:db8:ff::53"}}},
		"/ipv6/address": {
			{"address": hostLAN + "/64", "interface": "lan0", "from-pool": "isp"},
			{"address": hostOut + "/64", "interface": "out0", "from-pool": "isp"},
		},
	}
	if v4 {
		rows["/ip/address"] = append(rows["/ip/address"],
			map[string]any{"address": "192.0.2.1/24", "interface": "lan0"},
			map[string]any{"address": "198.51.100.1/24", "interface": "out0"})
		rows[dnss.ViewPath][0]["servers"] = []string{"2001:db8:ff::53", "192.0.2.53"}
	}
	e := effOf(t, rows)
	var keys []schema.RowKey
	for _, r := range e.Rows("/ipv6/address") {
		if r.Get("from-pool").Str() != "" {
			keys = append(keys, schema.RowKey{Path: "/ipv6/address", ID: r.ID})
		}
	}
	return e, keys
}

func givePieces(t *testing.T, e *schema.Effective, keys []schema.RowKey, addrs ...string) {
	t.Helper()
	l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}}
	for i, k := range keys {
		v, err := e.Registry.Object("/ipv6/address").Field("address").Type.Normalize(addrs[i])
		if err != nil {
			t.Fatal(err)
		}
		l.Fields[k] = map[string]schema.LayerValue{"address": {Value: v, Owner: "pool"}}
	}
	e.Dynamic = l
}

func viewAddrLines(text string) []string {
	var out []string
	for _, l := range lines(text) {
		for _, p := range []string{"interface:", "outgoing-interface:", "access-control:"} {
			if strings.HasPrefix(l, p) {
				out = append(out, l)
			}
		}
	}
	return out
}

// A view whose zone, or outgoing interface, is numbered from a pool does not use the
// row's host part before the pool has a piece. It does not run (nothing is written for that address),
// and a refusal is not an apply error. With the piece it listens on the real address. Host parts ::1
// (the loopback twin) and ::53 are both covered; the IPv4 rows are the control.
func TestViewIgnoresAPoolRowWithNoPiece(t *testing.T) {
	for _, host := range []string{"::1", "::53"} {
		t.Run(host, func(t *testing.T) {
			e, keys := poolViewEff(t, host, "::2", false)
			v := renderOne(t, e)
			got := viewAddrLines(v.Text)
			for _, l := range got {
				if strings.Contains(l, host) && !strings.Contains(l, "2001") || strings.Contains(l, "::/64") || strings.HasSuffix(l, " ::2") {
					t.Errorf("placeholder written: %q", l)
				}
			}
			if v.Run || len(v.Listen) != 0 || len(v.Outgoing) != 0 {
				t.Errorf("a view with no address ran: run=%v listen=%v out=%v", v.Run, v.Listen, v.Outgoing)
			}
			if v.Waiting == "" {
				t.Error("no reason given for waiting")
			}
			givePieces(t, e, keys, "2001:db8:5:1"+host+"/64", "2001:db8:5:2::2/64")
			v = renderOne(t, e)
			if !v.Run {
				t.Fatalf("with the pieces it does not run: %s", v.Waiting)
			}
			got = viewAddrLines(v.Text)
			for _, w := range []string{"interface: 2001:db8:5:1" + host, "outgoing-interface: 2001:db8:5:2::2", "access-control: 2001:db8:5:1::/64 allow"} {
				if !slices.Contains(got, w) {
					t.Errorf("missing %q in %v", w, got)
				}
			}
		})
	}
	// The control: the IPv4 rows are used before the pieces arrive, the placeholders are not.
	e, _ := poolViewEff(t, "::1", "::2", true)
	v := renderOne(t, e)
	got := viewAddrLines(v.Text)
	for _, w := range []string{"interface: 192.0.2.1", "outgoing-interface: 198.51.100.1", "access-control: 192.0.2.0/24 allow"} {
		if !slices.Contains(got, w) {
			t.Errorf("control: missing %q in %v", w, got)
		}
	}
	for _, l := range got {
		if strings.Contains(l, "::") {
			t.Errorf("control: placeholder written: %q", l)
		}
	}
}
