# Break checks for the box CA and the management certificate using the kernel's addresses when the
# config has none (FRESH-CA-1). All of them run as unit tests, so no VM is needed.
# Run with MUTATIONS=freshca perl test/lab/mutate.pl
[
 { name => "the kernel's addresses are never used", file => "internal/recon/certificate/certificate.go", unit => "./internal/recon/certificate",
   from => 'return kernelMgmtAddresses(look, mgmtIfaces(e)), true', to => 'return nil, true',
   test => 'TestFreshInstallUsesKernelAddresses' },
 { name => "the kernel's addresses are used beside the config's", file => "internal/recon/certificate/certificate.go", unit => "./internal/recon/certificate",
   from => 'if a := configMgmtAddresses(e); len(a) > 0 {', to => 'if a := configMgmtAddresses(e); len(a) > 0 && false {',
   test => 'TestKernelAddressesOnlyWhenConfigHasNone' },
 { name => "a link-local address makes the CA", file => "internal/recon/certificate/certificate.go", unit => "./internal/recon/certificate",
   from => 'if p.IsValid() && !p.Addr().IsLinkLocalUnicast() {', to => 'if p.IsValid() {',
   test => 'TestLinkLocalOnlyMakesNoCA' },
 { name => "a port in a zone without management is read", file => "internal/recon/certificate/certificate.go", unit => "./internal/recon/certificate",
   from => 'if z.Get("disabled").Bool() || len(fwschema.ZoneManagement(z)) == 0 {', to => 'if z.Get("disabled").Bool() {',
   test => 'TestKernelAddressesOnlyWhenConfigHasNone' },
 { name => "the worker never notices a new address", file => "internal/recon/certificate/acme.go", unit => "./internal/recon/certificate",
   from => '!slices.Equal(now, running.CA.Kernel)', to => '!slices.Equal(now, now)',
   test => 'TestWorkerSeesKernelChange' },
 { name => "the worker asks for a pass when nothing changed", file => "internal/recon/certificate/acme.go", unit => "./internal/recon/certificate",
   from => '!slices.Equal(now, running.CA.Kernel)', to => 'true || !slices.Equal(now, running.CA.Kernel)',
   test => 'TestWorkerSeesKernelChange' },
 { name => "an IPv4 address with a long mask loses its prefix length", file => "internal/recon/sshd/expand.go", unit => "./internal/recon/sshd",
   from => 'ones -= 96', to => 'ones -= 0',
   test => 'TestWithMask' },
]
