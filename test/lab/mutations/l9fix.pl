# Break checks for the lab 9 fixes (A-5426 to A-5432). Run with MUTATIONS=l9fix perl test/lab/mutate.pl
# All of them run as unit tests, so no VM is needed. Each puts the old behaviour back, and the test beside the
# fix has to fail.
[
 # A-5426: a managed write builds with the dynamic layer, as a running build.
 { name => "a managed write's build is not a running build", file => "internal/commit/managed.go", unit => "./internal/commit",
   from => "eff := e.buildWith(running, al, true, func(", to => "eff := e.buildWith(running, al, false, func(",
   test => 'TestAManagedWriteKeepsTheDynamicLayer' },
 { name => "a build has no dynamic layer", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "\t\teff.Dynamic = e.opts.Dynamic(eff.HeldConfig(), ids, running)\n", to => "\t\t_ = ids\n",
   test => 'TestAManagedWriteKeepsTheDynamicLayer' },

 # A-5427: a route out by its down check follows the check.
 { name => "a route out by its check is drift", file => "internal/recon/netdev/routes.go", unit => "./internal/recon/netdev",
   from => "\t\t\t\tdr.Follows = \"its check is down\"\n", to => "",
   test => 'TestRouteOutByItsDownCheckIsNotDrift' },

 # A-5428: arp_ignore counts recorded addresses as the config wants them.
 { name => "a recorded address counts as the kernel has it", file => "internal/recon/netdev/sysctl.go", unit => "./internal/recon/netdev",
   from => "if strings.Contains(x.Addr, \":\") || owned(k) {", to => "if strings.Contains(x.Addr, \":\") || owned(k) && false {",
   test => 'TestArpIgnoreFollowsTheAddressesTheApplyLeaves' },
 { name => "the boot record's address is not counted", file => "internal/recon/netdev/sysctl.go", unit => "./internal/recon/netdev",
   from => "\t\t\tif !b.V6() {\n\t\t\t\td.HasV4[b.Iface] = true", to => "\t\t\tif false {\n\t\t\t\td.HasV4[b.Iface] = true",
   test => 'TestArpIgnoreCountsTheBootRecordsAddress' },

 # A-5429: the certificate worker's pass follows its own change.
 { name => "the certificate worker's pass is drift", file => "cmd/flintwalld/certpass.go", unit => "./cmd/flintwalld",
   from => "reconcile(recon.WithFollows(ctx, certFollows), cause)", to => "reconcile(recon.WithFollows(ctx, \"\"), cause)",
   test => 'TestTheCertificateWorkersPassFollowsItsOwnChange' },

 # A-5430: print kernel keeps the destination first.
 { name => "the destination is not kept first", file => "internal/cli/print.go", unit => "./internal/cli",
   from => "var kernelColumnsFirst = []string{\"dst-address\", ", to => "var kernelColumnsFirst = []string{",
   test => 'TestKernelColumnsKeepTheDestinationFirst' },

 # A-5432: a view the target has not is refused.
 { name => "an unknown view is answered", file => "internal/api/objects.go", unit => "./internal/api",
   from => "\tif slices.Contains(known, view) {\n\t\treturn nil\n\t}", to => "\tif true {\n\t\treturn nil\n\t}",
   test => 'TestAViewTheTargetHasNotIsRefused' },
]
