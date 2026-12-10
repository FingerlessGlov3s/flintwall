# Break checks for the fixes (A-4100 to A-4109): a filter-only apply restarts only BGP peers, bfd given to a
# second OSPF interface restarts the daemon, the session refresh actions' commands, the offset in BIRD's times and the
# ROA copy of the filter test read as it arrives.
#   VM=root@<address> MUTATIONS=r8routing perl test/lab/mutate.pl
# The lab ones run the Linux-only tests on the VM; the rest run with go test anywhere.
my $bird = "internal/recon/bird";
[
 { name => "a filter-only apply restarts every protocol that could not reload", file => "$bird/bird.go", unit => "./$bird",
   from => 'if o, ok := d.Model.Names[name]; !ok || o.Path != routing.BGPPeerPath {', to => 'if o, ok := d.Model.Names[name]; false && (!ok || o.Path != routing.BGPPeerPath) {',
   test => 'TestR8FilterApplyRestartsOnlyBGPPeers' },
 { name => "lab: a filter-only apply restarts the direct protocol and the caches", file => "$bird/bird.go",
   from => 'if o, ok := d.Model.Names[name]; !ok || o.Path != routing.BGPPeerPath {', to => 'if o, ok := d.Model.Names[name]; false && (!ok || o.Path != routing.BGPPeerPath) {',
   test => 'TestP8FilterApplyLeavesDirectAndRPKI' },
 { name => "a protocol that is no peer's is restarted when it is in the model", file => "$bird/bird.go", unit => "./$bird",
   from => 'if o, ok := d.Model.Names[name]; !ok || o.Path != routing.BGPPeerPath {', to => 'if o, ok := d.Model.Names[name]; !ok && o.Path != routing.BGPPeerPath {',
   test => 'TestR8FilterApplyRestartsOnlyBGPPeers' },
 { name => "bfd given to a second interface is made in the configure", file => "$bird/bird.go", unit => "./$bird",
   from => 'if _, ok := before[k]; !ok {', to => 'if _, ok := before[k]; false && !ok {',
   test => 'TestR8BFDOnForASecondInterfaceRestartsTheDaemon' },
 { name => "lab: bfd given to a second interface is made in the configure", file => "$bird/bird.go",
   from => 'if _, ok := before[k]; !ok {', to => 'if _, ok := before[k]; false && !ok {',
   test => 'TestP8OSPFBFDSecondInterface' },
 { name => "refresh-in is the old reload command", file => "$bird/status.go", unit => "./$bird",
   from => 'cmd = fmt.Sprintf("reload bgp in %q", proto)', to => 'cmd = fmt.Sprintf("reload in %q", proto)',
   test => 'TestR8SessionRefreshActions' },
 { name => "resend-out is the old reload command", file => "$bird/status.go", unit => "./$bird",
   from => 'cmd = fmt.Sprintf("reload bgp out %q", proto)', to => 'cmd = fmt.Sprintf("reload out %q", proto)',
   test => 'TestR8SessionRefreshActions' },
 { name => "lab: refresh-in is the old reload command", file => "$bird/status.go",
   from => 'cmd = fmt.Sprintf("reload bgp in %q", proto)', to => 'cmd = fmt.Sprintf("reload in %q", proto)',
   test => 'TestP8BGPRefreshActions' },
 { name => "a time with an offset is read in the core's zone", file => "internal/bird/ctl/parse.go", unit => "./internal/bird/ctl",
   from => 'time.Parse("2006-01-02 15:04:05-0700", s)', to => 'time.Parse("2006-01-02 15:04:05-0700x", s)',
   test => 'TestParseTimeWithOffsetIgnoresTheLocalZone' },
 { name => "the config asks BIRD for times with no offset", file => "internal/bird/conf/conf.go", unit => "./internal/bird/conf",
   from => 'w("timeformat base %q;", TimeLayout)', to => 'w("timeformat base iso long;")',
   test => 'TestTimeFormatsCarryTheOffset' },
 { name => "lab: the layout BIRD is given has no offset", file => "internal/bird/conf/conf.go",
   from => 'const TimeLayout = "%Y-%m-%d %H:%M:%S%z"', to => 'const TimeLayout = "%Y-%m-%d %H:%M:%S"',
   test => 'TestP8BIRDTimeCarriesTheOffset' },
 { name => "the ROA copy counts nothing", file => "$bird/filtertest.go", unit => "./$bird",
   from => '			n++
			_, err := fmt.Fprintf(w,', to => '			_, err := fmt.Fprintf(w,',
   test => 'TestR8CopyROAsReadsAReplyLargerThanDoHolds' },
 { name => "the ROA copy stops at the first line", file => "$bird/filtertest.go", unit => "./$bird",
   from => '			_, err := fmt.Fprintf(w, "\troute %s max %s as %s;\n", m[1], m[2], m[3])
			return err', to => '			fmt.Fprintf(w, "\troute %s max %s as %s;\n", m[1], m[2], m[3])
			return errTooMany',
   test => 'TestR8CopyROAsReadsAReplyLargerThanDoHolds' },
]
