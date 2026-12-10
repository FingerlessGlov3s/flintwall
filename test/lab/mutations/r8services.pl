# Break checks for the services lows (A-4130 to A-4139): the NTP key's ASCII: prefix, the pool sources that
# still answer, the LAN-side marks, LLDP's down ports, traceroute's unsent probes, WoL's frame source, the
# acme deactivate's save and the lab tests that read the kernel and the receivers. Run with
# MUTATIONS=r8services perl test/lab/mutate.pl. The entries with a unit run as unit tests; the others run
# the lab test on VM=root@<address>.
my $r = "internal/recon";
[
 # NTP
 { name => "ASCII: is not a prefix", file => "internal/schema/services/ntp.go", unit => "./internal/schema/services",
   from => "strings.CutPrefix(s, \"ASCII:\")", to => "\"\", false",
   test => 'TestNTPKeyPrefixesAreChronyds' },
 { name => "hex: in lower case is read as hexadecimal", file => "internal/schema/services/ntp.go", unit => "./internal/schema/services",
   from => "strings.CutPrefix(s, \"HEX:\")", to => "strings.CutPrefix(strings.ToUpper(s), \"HEX:\")",
   test => 'TestNTPKeyPrefixesAreChronyds' },
 { name => "a pool source that answers but left the answer is replaced", file => "$r/chrony/chrony.go", unit => "./$r/chrony",
   from => "if live[a] && !slices.Contains(all, a) {", to => "if false && live[a] && !slices.Contains(all, a) {",
   test => 'TestAPoolKeepsAnsweringSourcesThatLeftTheAnswer' },
 { name => "a silent source is kept for ever", file => "$r/chrony/chrony.go", unit => "./$r/chrony",
   from => "|| strings.Trim(f[5], \"0\") == \"\" {", to => "|| false {",
   test => 'TestAPoolKeepsAnsweringSourcesThatLeftTheAnswer' },
 { name => "the incomplete mark is a prefix", file => "$r/chrony/chrony.go", unit => "./$r/chrony",
   from => "if w != incompleteMark {", to => "if true {",
   test => 'TestIncompleteMarkIsNotAnExpandedPrefix' },

 # LLDP
 { name => "a port with no carrier counts its failed sends", file => "$r/lldp/engine.go", unit => "./$r/lldp",
   from => "down := !p.conn.Carrier()", to => "down := false",
   test => 'TestSendsFailingOnADownPortDoNotKillItsSocket' },
 { name => "a port with a carrier never gives up its sends", file => "$r/lldp/engine.go", unit => "./$r/lldp",
   from => "down := !p.conn.Carrier()", to => "down := true",
   test => 'TestSendsFailingOnADownPortDoNotKillItsSocket' },

 # Certificates
 { name => "a deactivate whose save failed answers deactivated", file => "$r/certificate/actions.go", unit => "./$r/certificate",
   from => "}); err != nil {\n\t\treturn nil, fmt.Errorf(\"the CA closed the account", to => "}); err != nil && false {\n\t\treturn nil, fmt.Errorf(\"the CA closed the account",
   test => 'TestDeactivateSaysWhenTheSaveFails' },

 # Traceroute
 { name => "a probe that could not be sent is a timeout", file => "$r/tool/trace.go", unit => "./$r/tool",
   from => "return probeResult{Status: \"error\", Err: err.Error()}", to => "return probeResult{Status: \"timeout\"}",
   test => 'TestAProbeThatCouldNotBeSentIsNotATimeout' },
 { name => "a run of unsent probes goes on to max-hops", file => "$r/tool/trace.go", unit => "./$r/tool",
   from => "if failed == len(res) && failed > 0 {", to => "if false {",
   test => 'TestATraceWhoseProbesCannotGoOutStopsAndSaysWhy' },
 { name => "a run of unsent probes is no error", file => "$r/tool/trace.go", unit => "./$r/tool",
   from => "return fmt.Errorf(\"traceroute could not send its probes: %s\", first)", to => "return nil",
   test => 'TestATraceWhoseProbesCannotGoOutStopsAndSaysWhy' },
 { name => "a deadline is an error", file => "$r/tool/trace.go", unit => "./$r/tool",
   from => "errors.Is(err, os.ErrDeadlineExceeded) || ", to => "errors.Is(err, os.ErrDeadlineExceeded) && false || ",
   test => 'TestAProbeThatCouldNotBeSentIsNotATimeout' },

 # Wake on LAN
 { name => "an ethernet frame is built with no source", file => "$r/tool/wol.go", unit => "./$r/tool",
   from => "if method == \"ethernet\" && len(info.MAC) != 6 {", to => "if false {",
   test => 'TestWolUDPFromAnInterfaceWithNoHardwareAddress' },

 # SNMP
 { name => "a waiting interface raises no alarm", file => "$r/snmpd/snmpd.go", unit => "./$r/snmpd",
   from => "d.Model.Enabled && len(d.Model.Waiting) > 0 {", to => "d.Model.Enabled && len(d.Model.Waiting) > 1000 {",
   test => 'TestWaitingInterfaceRaisesItsAlarmAndClearsWithTheAddress' },

 # The lab tests that read the kernel and the receivers
 { name => "the box's own interface address is not its own", file => "internal/netguard/netguard.go",
   from => "if a.Unmap().WithZone(\"\") == ip {\n\t\t\treturn true", to => "if a.Unmap().WithZone(\"\") == ip && false {\n\t\t\treturn true",
   test => 'TestAllowLocalWebhookAndMail' },
 { name => "a waiting interface raises no alarm (lab)", file => "$r/snmpd/snmpd.go",
   from => "d.Model.Enabled && len(d.Model.Waiting) > 0 {", to => "d.Model.Enabled && len(d.Model.Waiting) > 1000 {",
   test => 'TestSNMPListenWaitsForALeaseThatArrivesAfterTheCommit' },
 { name => "a dropped IPv4 lease leaves its history row open (lab)", file => "$r/dhcp/state.go",
   from => "\t\tc.end4(cl, now, why)\n\t\tcl.L4 = nil", to => "\t\tcl.L4 = nil",
   test => 'TestARemovedClientsLeaseIsDropped' },
 { name => "a dropped delegation leaves its history row open (lab)", file => "$r/dhcp/state.go",
   from => "\t\tc.end6(cl, now, why)\n\t\tcl.L6 = nil", to => "\t\tcl.L6 = nil",
   test => 'TestARemovedClientsLeaseIsDropped' },
 { name => "a dropped IPv4 lease stays in the layer, so the kernel keeps its address (lab)", file => "$r/dhcp/state.go",
   from => "\t\tc.end4(cl, now, why)\n\t\tcl.L4 = nil", to => "\t\tc.end4(cl, now, why)",
   test => 'TestARemovedClientsLeaseIsDropped' },
]
