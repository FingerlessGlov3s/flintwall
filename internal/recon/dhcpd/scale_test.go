package dhcpd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// scaleTable is a table of n leases, half DHCPv4 and half DHCPv6, in a real state directory.
func scaleTable(tb testing.TB, n int) (*leaseTable, time.Time) {
	tb.Helper()
	now := time.Unix(1_700_000_000, 0).UTC()
	t := newLeaseTable(tb.TempDir(), 10000, func() time.Time { return now })
	var a []Lease
	for _, k := range scaleKea4(n / 2) {
		l := fromKea4(k)
		l.Server = fmt.Sprintf("dhcp%d", int(l.SubnetID)-1)
		a = append(a, l)
	}
	var b []Lease
	for _, k := range scaleKea6(n - n/2) {
		l := fromKea6(k)
		l.Server = fmt.Sprintf("dhcp6-%d", int(l.SubnetID)-1)
		b = append(b, l)
	}
	t.sync(4, a)
	t.sync(6, b)
	return t, now
}

func BenchmarkTableAll(b *testing.B) {
	for _, n := range leaseSizes {
		b.Run(fmt.Sprintf("%dk", n/1000), func(b *testing.B) {
			t, _ := scaleTable(b, n)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if len(t.All()) != n {
					b.Fatal("short")
				}
			}
		})
	}
}

func BenchmarkTableSave(b *testing.B) {
	for _, n := range leaseSizes {
		b.Run(fmt.Sprintf("%dk", n/1000), func(b *testing.B) {
			t, _ := scaleTable(b, n)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				t.mu.Lock()
				t.saveLocked()
				t.mu.Unlock()
			}
		})
	}
}

// renewMsg is Kea's hook message for one DHCPv4 client renewing.
func renewMsg4(i int, at time.Time) HookMessage {
	p := "LEASE4_"
	return HookMessage{Kind: "kea4", Args: []string{"hook", "lease4_renew"}, Env: map[string]string{
		p + "ADDRESS": scaleAddr4(i), p + "HWADDR": scaleMAC(i), p + "CLIENT_ID": "01:" + scaleMAC(i), p + "HOSTNAME": fmt.Sprintf("host%d.example.net", i),
		p + "SUBNET_ID": fmt.Sprint(1 + i%scaleServers), p + "VALID_LIFETIME": "3600", p + "CLTT": fmt.Sprint(at.Unix()), "QUERY4_IFACE_NAME": "vlan10"}}
}

func renewMsg6(i int, at time.Time) HookMessage {
	p := "LEASE6_"
	return HookMessage{Kind: "kea6", Args: []string{"hook", "lease6_renew"}, Env: map[string]string{
		p + "ADDRESS": scaleAddr6(i), p + "TYPE": "IA_NA", p + "DUID": "00:01:00:01:aa:bb:cc:dd:" + scaleMAC(i), p + "IAID": fmt.Sprint(i), p + "HWADDR": scaleMAC(i),
		p + "HOSTNAME": fmt.Sprintf("host%d.example.net", i), p + "SUBNET_ID": fmt.Sprint(1 + i%scaleServers), p + "VALID_LIFETIME": "3600",
		p + "PREFERRED_LIFETIME": "1800", p + "CLTT": fmt.Sprint(at.Unix()), "QUERY6_IFACE_NAME": "vlan10", "QUERY6_REMOTE_ADDR": "fe80::1"}}
}

// BenchmarkApplyRenew is one renew hook message into a full table, with the save it causes and no
// emit: the cost under the table's lock.
func BenchmarkApplyRenew(b *testing.B) {
	serverOf := func(family int, subnet uint32) string { return fmt.Sprintf("dhcp%d", subnet-1) }
	for _, n := range leaseSizes {
		for _, fam := range []int{4, 6} {
			b.Run(fmt.Sprintf("v%d/%dk", fam, n/1000), func(b *testing.B) {
				t, now := scaleTable(b, n)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					at := now.Add(time.Duration(i+1) * time.Second)
					if fam == 4 {
						t.apply(renewMsg4(i%(n/2), at), serverOf)
					} else {
						t.apply(renewMsg6(i%(n-n/2), at), serverOf)
					}
				}
			})
		}
	}
}

// BenchmarkSyncUnchanged is the 15 second resync when Kea's store has not changed.
func BenchmarkSyncUnchanged(b *testing.B) {
	for _, n := range leaseSizes {
		b.Run(fmt.Sprintf("%dk", n/1000), func(b *testing.B) {
			t, _ := scaleTable(b, n)
			var have []Lease
			for _, k := range scaleKea4(n / 2) {
				l := fromKea4(k)
				l.Server = fmt.Sprintf("dhcp%d", int(l.SubnetID)-1)
				have = append(have, l)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				t.sync(4, have)
			}
		})
	}
}

// scaleEffective is a config with scaleServers servers of each family, with aliases on some, and
// scaleStatics static leases of each family; every fifth static lease belongs to a client in
// scaleTable, and every tenth has aliases.
func scaleEffective(tb testing.TB, statics int) *schema.Effective {
	tb.Helper()
	reg, err := all.Registry()
	if err != nil {
		tb.Fatal(err)
	}
	cb := schema.EmptyConfig().Edit()
	n := 0
	put := func(path string, f map[string]any) {
		o := reg.Object(path)
		if o == nil {
			tb.Fatalf("no object %s", path)
		}
		n++
		r := schema.NewRow(fmt.Sprintf("01J%023d", n), "")
		for k, v := range f {
			fd := o.Field(k)
			if fd == nil {
				tb.Fatalf("%s has no field %s", path, k)
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := fd.Type.Normalize(v)
			if err != nil {
				tb.Fatalf("%s %s=%v: %v", path, k, v, err)
			}
			r = r.With(k, val)
		}
		cb.Put(path, r)
	}
	for i := 0; i < scaleServers; i++ {
		f := map[string]any{"name": fmt.Sprintf("dhcp%d", i), "interface": fmt.Sprintf("vlan%d", 10+i)}
		f6 := map[string]any{"name": fmt.Sprintf("dhcp6-%d", i), "interface": fmt.Sprintf("vlan%d", 10+i), "addresses": true}
		if i%4 == 0 {
			f["aliases"] = []string{"clients"}
			f6["aliases"] = []string{"clients6"}
		}
		put(dhcpsrv.ServerPath, f)
		put(dhcpsrv.Server6Path, f6)
	}
	for s := 0; s < statics; s++ {
		i := s * 5 // a client of scaleTable
		f := map[string]any{"server": fmt.Sprintf("dhcp%d", i%scaleServers), "address": scaleAddr4(i), "mac-address": scaleMAC(i)}
		f6 := map[string]any{"server": fmt.Sprintf("dhcp6-%d", i%scaleServers), "address": "::" + fmt.Sprintf("%x", 0x100+s), "mac-address": scaleMAC(i)}
		if s%10 == 0 {
			f["aliases"] = []string{"statics"}
			f6["aliases"] = []string{"statics6"}
		}
		put(dhcpsrv.LeasePath, f)
		put(dhcpsrv.Lease6Path, f6)
	}
	return &schema.Effective{Registry: reg, Config: cb.Done()}
}

// countSink records alias entries; AddDynamic is called for every entry on every pass.
type countSink struct {
	mu      sync.Mutex
	entries map[string]time.Duration
	adds    int
}

func (c *countSink) AddDynamic(alias, addr, owner string, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.adds++
	if c.entries == nil {
		c.entries = map[string]time.Duration{}
	}
	c.entries[alias+"|"+addr+"|"+owner] = d
}
func (c *countSink) RemoveDynamic(alias, addr, owner string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, alias+"|"+addr+"|"+owner)
	return nil
}

func (c *countSink) digest() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var keys []string
	for k := range c.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintln(h, k)
	}
	return fmt.Sprintf("%d entries %s", len(keys), hex.EncodeToString(h.Sum(nil))[:16])
}

func BenchmarkFollowAliases(b *testing.B) {
	e := scaleEffective(b, scaleStatics)
	for _, n := range leaseSizes {
		b.Run(fmt.Sprintf("%dk", n/1000), func(b *testing.B) {
			t, _ := scaleTable(b, n)
			s := &Subsystem{aliasEntries: map[string]bool{}}
			sink := &countSink{}
			leases := t.All()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.followAliases(e, leases, sink)
			}
		})
	}
}

// BenchmarkFollow is the whole of what each lease event does after the table: follow.
func BenchmarkFollow(b *testing.B) {
	e := scaleEffective(b, scaleStatics)
	for _, n := range leaseSizes {
		b.Run(fmt.Sprintf("%dk", n/1000), func(b *testing.B) {
			s := &Subsystem{aliasEntries: map[string]bool{}}
			s.leases, _ = scaleTable(b, n)
			s.routes = newPDRoutes(nil)
			s.o.Aliases = &countSink{}
			s.env = envFor(e)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.follow()
			}
		})
	}
}

// BenchmarkStaticStatusRows is the status listing of the static leases: one staticStatus call per row.
func BenchmarkStaticStatusRows(b *testing.B) {
	e := scaleEffective(b, 200)
	rows := e.Rows(dhcpsrv.LeasePath)
	for _, n := range leaseSizes {
		b.Run(fmt.Sprintf("%dk", n/1000), func(b *testing.B) {
			s := &Subsystem{}
			s.leases, _ = scaleTable(b, n)
			s.routes = newPDRoutes(nil)
			s.snoop = newSnooper(nil)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for _, r := range rows {
					s.staticStatus(r)
				}
			}
		})
	}
}

func envFor(e *schema.Effective) *recon.ActionEnv {
	return &recon.ActionEnv{Running: func() *schema.Effective { return e }}
}

// BenchmarkEventCycle is what one renew costs end to end: the hook message into the table, the
// event it makes, and what follows from it (aliases and routes), with the state file debounced as
// it is in the daemon.
func BenchmarkEventCycle(b *testing.B) {
	e := scaleEffective(b, scaleStatics)
	serverOf := func(family int, subnet uint32) string { return fmt.Sprintf("dhcp%d", subnet-1) }
	for _, n := range leaseSizes {
		for _, fam := range []int{4, 6} {
			b.Run(fmt.Sprintf("v%d/%dk", fam, n/1000), func(b *testing.B) {
				s := &Subsystem{aliasEntries: map[string]bool{}}
				s.leases, _ = scaleTable(b, n)
				s.leases.saveEvery = time.Hour
				s.leases.emit = s.emit
				s.routes = newPDRoutes(nil)
				s.o.Aliases = &countSink{}
				s.env = envFor(e)
				now := time.Unix(1_700_000_000, 0).UTC()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					at := now.Add(time.Duration(i+1) * time.Second)
					if fam == 4 {
						s.leases.apply(renewMsg4(i%(n/2), at), serverOf)
					} else {
						s.leases.apply(renewMsg6(i%(n-n/2), at), serverOf)
					}
					// The pass the follow worker makes after the event (one per event here, the worst case).
					s.follow()
				}
			})
		}
	}
}
