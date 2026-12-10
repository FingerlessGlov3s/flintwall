# Break checks for the lease counts a DHCP network shows (active-leases, pool-used), counted from the
# lease set and not from Kea's counter, which went to -3.
# Run with MUTATIONS=dnsconflicts perl test/lab/mutate.pl
my $d = "internal/recon/dhcpd";
[
 { name => "a lease that is not bound is counted as assigned", file => "$d/status.go", unit => "./$d",
   from => 'l.Family == family && l.State == "bound" && l.Type == typ', to => 'l.Family == family && l.Type == typ',
   test => 'TestAssignedIsCountedFromTheLeaseSet' },
 { name => "a lease in another subnet is counted as assigned", file => "$d/status.go", unit => "./$d",
   from => ' && slices.Contains(subnets, l.SubnetID) {', to => ' && (slices.Contains(subnets, l.SubnetID) || true) {',
   test => 'TestAssignedIsCountedFromTheLeaseSet' },
 { name => "the count is a running total of adds less releases", file => "$d/status.go", unit => "./$d",
   from => 'return countAssigned(s.leases.view(), family, subnets, typ)', to => 'return countAssigned(s.leases.view(), family, subnets, typ) - 1',
   test => 'TestAssignedIsCountedFromTheLeaseSet' },
 { name => "a release that arrives after the next bind ends the new lease", file => "$d/leases.go", unit => "./$d",
   from => 'return !at.IsZero() && at.Before(last.at) && last.at.Sub(at) < stampKeep', to => 'return false && !at.IsZero() && at.Before(last.at) && last.at.Sub(at) < stampKeep',
   test => 'TestHookEventsAreAppliedInTheOrderKeaRanThem' },
 { name => "a bind that arrives after the release that followed it brings the lease back", file => "$d/leases.go", unit => "./$d",
   from => 'if t.staleLocked(l.Key(), m.At, cltt) {
			return
		}
		t.stampLocked(l.Key(), m.At, cltt)
		evs = append(evs, t.upsertLocked(l, false)...)', to => 'evs = append(evs, t.upsertLocked(l, false)...)',
   test => 'TestHookEventsAreAppliedInTheOrderKeaRanThem' },
 { name => "the time of a release is not kept, so a late bind is not stale", file => "$d/leases.go", unit => "./$d",
   from => '		t.stampLocked(key, m.At, cltt)
		evs = append(evs, t.removeLocked(family, addr, reason)...)', to => '		evs = append(evs, t.removeLocked(family, addr, reason)...)',
   test => 'TestHookEventsAreAppliedInTheOrderKeaRanThem' },
 { name => "an expiry of the binding before ends a lease that has time left", file => "$d/leases.go", unit => "./$d",
   from => 'live(cur) && !cur.Expires().IsZero() && t.now().Before(cur.Expires()) {', to => 'false && live(cur) && !cur.Expires().IsZero() && t.now().Before(cur.Expires()) {',
   test => 'TestHookEventsAreAppliedInTheOrderKeaRanThem' },
]
