# Break checks for the first real-iPhone run's two faults (A-3900 to A-3909). Each breaks one fix and names the
# test that must notice; all are unit tests that run on this PC:
#   MUTATIONS=p9iphone perl test/lab/mutate.pl
my $ip = "internal/iphone";
my $nd = "internal/recon/netdev";
[
 { name => "a phone that went away mid-pairing is never noticed, so its reset is taken for a denial", file => "$ip/iphone.go", unit => "./$ip",
   from => 'return !here || bus != p.Bus || dev != p.Dev', to => 'return bus < 0 && dev < 0 && here',
   test => 'TestAPhoneThatResetsAfterTrustIsWaitedFor' },
 { name => "a phone that came back is not asked again", file => "$ip/iphone.go", unit => "./$ip",
   from => 'if v := m.ask(ctx, "validate", cur.UDID()); v.State == Paired {', to => 'if v := m.ask(ctx, "validate", cur.UDID()); v.State == Paired && false {',
   test => 'TestAPhoneThatResetsAfterTrustIsWaitedFor' },
 { name => "a lockdown connection failure is not read as a phone that went away", file => "$ip/iphone.go", unit => "./$ip",
   from => 'strings.Contains(low, "could not connect to lockdownd")', to => 'strings.Contains(low, "could not connect to lockdownd-x")',
   test => 'TestClassifyFromSourceRows' },
 { name => "the new netdev after a configuration switch is taken from any port", file => "$nd/tether.go", unit => "./$nd",
   from => 'li.USB != nil && li.USB.Port == port', to => 'li.USB != nil',
   test => 'TestTetherAfterSwitchNamesTheNewNetdev' },
 { name => "the new netdev after a configuration switch is not named", file => "$nd/tether.go", unit => "./$nd",
   from => 'return li, changes, true', to => 'return li, changes[:0], true',
   test => 'TestTetherAfterSwitchNamesTheNewNetdev' },
 { name => "a tether that is not up after the switch is never raised again", file => "$nd/tether.go", unit => "./$nd",
   from => '_ = set(li)', to => '_ = li',
   test => 'TestRaiseTetherRetriesAfterASwitch' },
 { name => "a paired answer is kept although the box holds no record", file => "$ip/iphone.go", unit => "./$ip",
   from => 'ok && !rec.HasRecord(udid)', to => 'ok && !rec.HasRecord(udid) && false',
   test => 'TestPairedIsNotKeptWithoutARecord' },
 { name => "a pair action leaves the answers kept before a re-enumeration", file => "$ip/iphone.go", unit => "./$ip",
   from => '	m.forgetPhone(p)
', to => '',
   test => 'TestPairedIsNotKeptWithoutARecord' },
 { name => "a running link hides the refusal in the status", file => "$nd/tether.go", unit => "./$nd",
   from => 'case running && known && (r.State', to => 'case false && running && known && (r.State',
   test => 'TestStatusShowsARefusalOnARunningLink' },
 { name => "a row that finds no device never says which field it missed", file => "$nd/tether.go", unit => "./$nd",
   from => 'if f.want != "" && f.want != f.got {', to => 'if false {',
   test => 'TestNoMatchSaysWhichFieldDidNotMatch' },
 { name => "the iphone protocol does not take an ipheth link", file => "$nd/tether.go", unit => "./$nd",
   from => 'iface.TetherDrivers[t.Protocol] != u.Driver {
		return false', to => 'true {
		return false',
   test => 'TestIPhoneProtocolTakesAnIphethLink' },
];
