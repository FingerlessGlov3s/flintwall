package netdev

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

const fileArpIgnore = "ipv4/conf/%s/arp_ignore"

// A-5428, lab 9 finding 3. The end of a lease, or a commit that takes an interface's last IPv4 address
// away, logged arp_ignore drift: the plan counted the kernel's addresses as they were before the apply, so
// it kept arp_ignore at 1, and the read-back, with the address gone, wanted 0. An address on the record
// now counts only as the config wants it, so the apply that takes it away writes 0 itself, and the read-back
// agrees. Controls: an address another program put there (not on the record) still holds 1, and so does a
// recorded address the config still wants. arp_ignore is IPv4's alone: an IPv6 address on the record or
// not changes nothing (the IPv6 case).
func TestArpIgnoreFollowsTheAddressesTheApplyLeaves(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ip/address", row(t, o["/ip/address"], "01J0000000000000000000000A", map[string]any{"interface": "lan", "address": "203.0.113.1/24"}))
	})
	d := sysctlDesired(e)
	lease := AddrInfo{Addr: "192.0.2.114/24", Iface: "wan"}
	lan := AddrInfo{Addr: "203.0.113.1/24", Iface: "lan"}
	v6 := AddrInfo{Addr: "2001:db8:73::155/128", Iface: "wan"}
	kernel := map[string]AddrInfo{"192.0.2.114/24 on wan": lease, "203.0.113.1/24 on lan": lan, "2001:db8:73::155/128 on wan": v6}
	onRecord := map[string]bool{"192.0.2.114/24 on wan": true, "203.0.113.1/24 on lan": true, "2001:db8:73::155/128 on wan": true}

	actual := func(recorded map[string]bool) *SysctlActual {
		others := othersV4(kernel, func(k string) bool { return recorded[k] })
		a := &SysctlActual{Ifaces: map[string]IfaceValues{}}
		for _, n := range []string{"wan", "lan"} {
			// Both held arp_ignore 1 while their addresses were wanted.
			a.Ifaces[n] = IfaceValues{Exists: true, MTU: 1500, HasV4: others[n], Values: Values{fileArpIgnore: "1"}}
		}
		return a
	}
	s := &SysctlIf{}
	writes := func(a *SysctlActual) map[string]string {
		out := map[string]string{}
		for _, op := range s.Plan(&d, a) {
			for k, v := range op.Data.(sysctlAction).Writes {
				out[k] = v
			}
		}
		return out
	}

	// The lease's address is on the record and no longer wanted: the same apply writes 0 on wan.
	w := writes(actual(onRecord))
	if w["ipv4/conf/wan/arp_ignore"] != "0" {
		t.Errorf("the apply that takes the lease's address away: writes %v, want wan's arp_ignore 0", w)
	}
	// Control: lan's address is on the record and wanted, so lan keeps 1.
	if v, ok := w["ipv4/conf/lan/arp_ignore"]; ok {
		t.Errorf("control: lan's wanted address, and arp_ignore written %q", v)
	}
	// And the read-back after the apply, the address gone and 0 written, finds no difference.
	after := actual(onRecord)
	st := after.Ifaces["wan"]
	st.Values = d.wantOn("wan", IfaceValues{Exists: true, MTU: 1500, HasV4: true}) // the rest as the kernel holds it
	st.Values[fileArpIgnore] = "0"                                                  // what the apply wrote
	if dr := driftValues("settings of wan", d.wantOn("wan", st), st.Values); len(dr) != 0 {
		t.Errorf("the read-back after the apply: %+v", dr)
	}

	// Control: the same address put there by another program (not on the record) holds 1.
	notOurs := map[string]bool{"203.0.113.1/24 on lan": true, "2001:db8:73::155/128 on wan": true}
	if w := writes(actual(notOurs)); len(w) != 0 {
		t.Errorf("control, an address not on the record: writes %v, want arp_ignore left at 1", w)
	}
	// The IPv6 case: an IPv6 address alone, on the record or not, never holds arp_ignore at 1.
	if others := othersV4(map[string]AddrInfo{"2001:db8:73::155/128 on wan": v6}, func(string) bool { return false }); others["wan"] {
		t.Error("an IPv6 address counted as IPv4")
	}
}

// A-5428: the boot record's management address, which the core keeps in place, is on the address record
// once put back, so it counts as wanted for arp_ignore. With management-from=config it doesn't.
func TestArpIgnoreCountsTheBootRecordsAddress(t *testing.T) {
	e := effective(t, func(*schema.Builder, map[string]*schema.Object) {})
	rec := BootRecord{Port: "eth0", Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.211/24"), netip.MustParsePrefix("2001:db8:90::11/64")}}
	s := &SysctlIf{k: &Kernel{BootRecord: func() (BootRecord, bool) { return rec, true }}}
	got, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	if d := got.(*SysctlDesired); !d.HasV4["eth0"] || d.want("eth0", false)[fileArpIgnore] != "1" {
		t.Errorf("the boot's IPv4 address on eth0: HasV4 %v, arp_ignore %q", d.HasV4, d.want("eth0", false)[fileArpIgnore])
	}
	// Control: no boot record, nothing counted.
	s = &SysctlIf{k: &Kernel{}}
	got, _ = s.Desired(e)
	if got.(*SysctlDesired).HasV4["eth0"] {
		t.Error("control: no boot record and eth0 counted")
	}
}
