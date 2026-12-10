package fw

import (
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/store"
)

// A-3733: the firewall's dynamic-ipv6-host alias and an AAAA record's address-alias read an interface's
// addresses through one function, so they hold the same addresses for the same kernel, a SLAAC address
// (one no address row holds) among them. The controls are an IPv4 address and a link-local one on the same
// interface, which neither holds, and an interface with no such address, which holds nothing.
func TestTheFirewallAliasAndTheRecordReadTheSameAddresses(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	o := reg.Object(fwschema.AliasPath)
	row := schema.NewRow(schema.NewID(), "")
	for k, v := range map[string]any{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []any{"::10", "::20"}} {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		row = row.With(k, val)
	}
	b.Put(fwschema.AliasPath, row)
	c := b.Done()
	e := &schema.Effective{Registry: reg, Config: c}

	kernel := map[string][]IfAddr{"lan0": {
		{Addr: netip.MustParseAddr("2001:db8:5:0:a8bb:ccff:fedd:ee11"), Bits: 64, Global: true},
		{Addr: netip.MustParseAddr("2001:db8:6:0:a8bb:ccff:fedd:ee11"), Bits: 64, Global: true, Deprecated: true},
		{Addr: netip.MustParseAddr("192.0.2.1"), Bits: 24, Global: true},
		{Addr: netip.MustParseAddr("fe80::a8bb:ccff:fedd:ee11"), Bits: 64},
	}}
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAliases(Options{Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, dir)
	if err != nil {
		t.Fatal(err)
	}
	a.world = World{Addrs: kernel}
	_, v6 := a.Contents(c, "hosts")
	var fromFirewall []netip.Addr
	for _, r := range v6 {
		fromFirewall = append(fromFirewall, r.First)
	}
	fromRecord := dnss.AliasAddrsLive(e, "hosts", func(i string) []liveaddr.KernelAddr { return kernel[i] })
	slices.SortFunc(fromFirewall, func(x, y netip.Addr) int { return x.Compare(y) })
	if !slices.Equal(fromFirewall, fromRecord) {
		t.Errorf("the firewall's alias holds %v and the record's alias %v", fromFirewall, fromRecord)
	}
	want := []string{"2001:db8:5::10", "2001:db8:5::20", "2001:db8:6::10", "2001:db8:6::20"}
	var got []string
	for _, x := range fromFirewall {
		got = append(got, x.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("held %v, want %v: the SLAAC prefix and the deprecated one (include-deprecated defaults on), no IPv4 or link-local", got, want)
	}
	// The control: an interface the kernel has nothing global on holds nothing, in both.
	a.world = World{Addrs: map[string][]IfAddr{"lan0": {{Addr: netip.MustParseAddr("192.0.2.1"), Bits: 24, Global: true}}}}
	a.mu.Lock()
	a.gen++
	a.mu.Unlock()
	if _, v6 := a.Contents(c, "hosts"); len(v6) != 0 {
		t.Errorf("an interface with only IPv4 holds %v", v6)
	}
	if got := dnss.AliasAddrsLive(e, "hosts", func(string) []liveaddr.KernelAddr { return []liveaddr.KernelAddr{{Addr: netip.MustParseAddr("192.0.2.1"), Bits: 24, Global: true}} }); len(got) != 0 {
		t.Errorf("the record holds %v for an interface with only IPv4", got)
	}
}
