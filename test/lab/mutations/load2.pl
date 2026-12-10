# Break checks for the load work (M8-METAL-LOAD, A-4640 to A-4644). Run with
# MUTATIONS=load2 perl test/lab/mutate.pl. These run here. The interface view's speed (A-4640) is checked on a net
# VM by TestInterfaceViewSpeedIsTheDrivers in internal/recon/netdev, whose break checks are in the results file.
[
 { name => "the pools' listing is kept past the status TTL", file => "internal/recon/platform/platform.go", unit => "./internal/recon/platform",
   from => 's.poolsHave && age >= 0 && age < s.statusTTL {', to => 's.poolsHave && age >= 0 {',
   test => 'TestPoolListIsKeptForTheStatusTTLOnly' },
 { name => "the pools' listing is never kept", file => "internal/recon/platform/platform.go", unit => "./internal/recon/platform",
   from => 's.poolsHave && age >= 0 && age < s.statusTTL {', to => 'false && s.poolsHave && age >= 0 {',
   test => 'TestPoolListIsKeptForTheStatusTTLOnly' },
 { name => "a failed pools' listing is kept", file => "internal/recon/platform/platform.go", unit => "./internal/recon/platform",
   from => 'if err != nil || ctx.Err() != nil {
		return nil
	}
	var pools []string', to => 'if _ = err; ctx.Err() != nil {
		return nil
	}
	var pools []string',
   test => 'TestPoolListIsKeptForTheStatusTTLOnly' },
 { name => "a pools' listing for a caller that went away is kept", file => "internal/recon/platform/platform.go", unit => "./internal/recon/platform",
   from => 'if err != nil || ctx.Err() != nil {
		return nil
	}
	var pools []string', to => 'if err != nil {
		return nil
	}
	var pools []string',
   test => 'TestPoolListIsKeptForTheStatusTTLOnly' },
]
