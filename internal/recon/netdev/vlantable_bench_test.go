package netdev

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// vlanWorld is a filtering bridge br0 with nports ports and one VLAN row that puts VLANs 1 to
// 4094 on every port as tagged, and on br0 itself. Names are generated.
func vlanWorld(tb testing.TB, nports int) *schema.Effective {
	tb.Helper()
	tagged := make([]any, 0, nports+1)
	for i := 0; i < nports; i++ {
		tagged = append(tagged, fmt.Sprintf("eth%d", i+1))
	}
	tagged = append(tagged, "br0")
	return effective(tb, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/bridge", row(tb, o["/interface/bridge"], "01J0000000000000000000000B", map[string]any{"name": "br0", "vlan-filtering": true}))
		for i := 0; i < nports; i++ {
			id := fmt.Sprintf("01J00000000000000000P%05d", i)
			b.Put("/interface/bridge/port", row(tb, o["/interface/bridge/port"], id, map[string]any{"interface": fmt.Sprintf("eth%d", i+1), "bridge": "br0"}))
		}
		b.Put("/interface/bridge/vlan", row(tb, o["/interface/bridge/vlan"], "01J0000000000000000000000V", map[string]any{"bridge": "br0", "vlan-ids": []any{"1-4094"}, "tagged": tagged}))
	})
}

// vlanActual is a kernel that holds exactly the desired table (kept = every entry), or a share
// of it, with every port and the bridge present.
func vlanActual(d *LinksDesired, keep func(i int) bool) *LinksActual {
	a := &LinksActual{Links: map[string]LinkInfo{}, Tables: map[string][]VLANEntry{}, Members: map[string]string{}}
	a.Links["br0"] = LinkInfo{Index: 1, Name: "br0", Kind: "bridge"}
	for _, m := range d.Members {
		a.Links[m.Iface] = LinkInfo{Name: m.Iface, Kind: "ethernet", Master: "br0"}
		a.Members[m.Iface] = "br0"
	}
	for i, e := range d.Tables["br0"] {
		if keep(i) {
			a.Tables["br0"] = append(a.Tables["br0"], e)
		}
	}
	return a
}

func BenchmarkVLANDesired(b *testing.B) {
	for _, n := range []int{5, 20} {
		e := vlanWorld(b, n)
		b.Run(fmt.Sprintf("%dports", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := (&Links{k: &Kernel{}}).Desired(e); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVLANDiff(b *testing.B) {
	for _, n := range []int{5, 20} {
		st, err := (&Links{k: &Kernel{}}).Desired(vlanWorld(b, n))
		if err != nil {
			b.Fatal(err)
		}
		d := st.(LinksDesired)
		for _, c := range []struct {
			name string
			keep func(int) bool
		}{{"same", func(int) bool { return true }}, {"half", func(i int) bool { return i%2 == 0 }}} {
			a := vlanActual(&d, c.keep)
			b.Run(fmt.Sprintf("%dports/%s", n, c.name), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					tableDiff(&d, a, "br0", nil)
				}
			})
		}
	}
}
