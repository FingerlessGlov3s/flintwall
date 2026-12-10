# Break checks for the services fixes. Every one runs as a plain go test:
#   MUTATIONS=p6services perl test/lab/mutate.pl
[
 { name => "a bandwidth server keeps all of iperf3's output", file => "internal/recon/tool/server.go", unit => "./internal/recon/tool",
   from => "return &tailBuffer{max: maxKept}, &tailBuffer{max: maxKept}", to => "return &tailBuffer{max: 1 << 40}, &tailBuffer{max: 1 << 40}",
   test => 'TestBandwidthServerKeepsOnlyTheEndOfItsOutput' },
 { name => "a restored lease is judged by the wall clock", file => "internal/recon/dhcp/state.go", unit => "./internal/recon/dhcp",
   from => "	c.onClock(rt.Now())
", to => "",
   test => 'TestRestoredLeaseSurvivesAWallClockStep' },
 { name => "a restored lease's delegation is judged by the wall clock", file => "internal/recon/dhcp/state.go", unit => "./internal/recon/dhcp",
   from => "if l := cl.L6; l != nil {
			l.Bound, l.Start = store.OnClock(now, l.Bound), store.OnClock(now, l.Start)", to => "if l := cl.L6; l != nil {
			_ = l",
   test => 'TestRestoredLeaseSurvivesAWallClockStep' },
 { name => "a restored alias entry is judged by the wall clock", file => "internal/recon/fw/aliases.go", unit => "./internal/recon/fw",
   from => "a.st.Dynamic[i].Expires = store.OnClock(o.Now(), a.st.Dynamic[i].Expires)", to => "_ = i",
   test => 'TestRestoredTimedEntryIgnoresAWallClockStep' },
 { name => "a name not asked for yet raises the unresolved alarm", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => 'if len(addrs) == 0 && !s.lookedUp(r.Get("address").Str()) {', to => 'if false && len(addrs) == 0 && !s.lookedUp(r.Get("address").Str()) {',
   test => 'TestFailedFirstLookupIsRetried' },
 { name => "a literal of the other family waits for a lookup", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => "if _, err := netip.ParseAddr(name); err == nil {
		return true", to => "if _, err := netip.ParseAddr(name); err == nil {
		return false",
   test => 'TestWrongFamilyLiteralIsUnresolvedAtOnce' },
 { name => "a failed first lookup asks for no new pass", file => "internal/recon/chrony/chrony.go", unit => "./internal/recon/chrony",
   from => "if first && !(err == nil && len(all) > 0) {", to => "if false && first && !(err == nil && len(all) > 0) {",
   test => 'TestFailedFirstLookupIsRetried' },
]
