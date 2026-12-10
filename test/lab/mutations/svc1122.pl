# Break checks for the service fixes (A-2326, A-2821). Unit tests only.
# Run with MUTATIONS=svc1122 perl test/lab/mutate.pl
[
 { name => "the circuit id is taken from sub-option 2", file => "internal/schema/dhcpsrv/types.go", unit => "./internal/schema/dhcpsrv",
   from => "if b[0] == 1 {", to => "if b[0] == 2 {",
   test => 'TestCircuitFromSubOptions' },
 { name => "the length byte is read short", file => "internal/schema/dhcpsrv/types.go", unit => "./internal/schema/dhcpsrv",
   from => "n := int(b[1])", to => "n := int(b[1]) & 3",
   test => 'TestCircuitFromSubOptions' },
 { name => "every lease id matches a reservation", file => "internal/schema/dhcpsrv/types.go", unit => "./internal/schema/dhcpsrv",
   from => "return k == lease", to => "return k == lease || lease != \"\"",
   test => 'TestAgentIDMatchesKeasStoredForm' },
 { name => "the lease's id is read from the remote id member", file => "internal/recon/dhcpd/leases.go", unit => "./internal/recon/dhcpd",
   from => "dhcpsrv.CircuitFromSubOptions(uc.ISC.RAI.Sub1), uc.ISC.RAI.Remote", to => "dhcpsrv.CircuitFromSubOptions(uc.ISC.RAI.Remote), uc.ISC.RAI.Remote",
   test => 'TestExtendedReadsTheCircuitIDKeaStores' },
 { name => "the static index looks up the id as text", file => "internal/recon/dhcpd/staticidx.go", unit => "./internal/recon/dhcpd",
   from => "look('a', l.CircuitID)", to => "look('a', dhcpsrv.AgentIDKey(l.CircuitID))",
   test => 'TestCircuitIDReservationMatchesKeasSpelling' },
]
