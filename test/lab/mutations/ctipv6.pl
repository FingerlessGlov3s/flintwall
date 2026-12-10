# Break checks for a container's IPv6 addresses being usable when it is reported running (CT-NET-IPV6-REACH-1,
# A-2560). Run with MUTATIONS=ctipv6 perl test/lab/mutate.pl. The network test runs on a container box
# (the HA-capable net VM): it reads the container's own address table at the moment the state says running, and the
# peer on the physical port pings the address once.
[
 { name => "a container runs before its IPv6 addresses finish duplicate address detection", file => "internal/container/host/host_linux.go",
   from => "return netattach.WaitUsable(c.ID, dadWait)", to => "return nil",
   test => 'TestEveryContainerNetworks' },
 { name => "the DAD wait treats a tentative address as usable", file => "internal/container/netattach/dad.go",
   from => "waiting = append(waiting, a.IP.String())", to => "_ = a",
   unit => "./internal/container/netattach", test => "TestWaitUsable" },
 { name => "the DAD wait does not fail on a failed address", file => "internal/container/netattach/dad.go",
   from => "case a.Flags&ifaDadFailed != 0:", to => "case false:",
   unit => "./internal/container/netattach", test => "TestWaitUsable" },
 { name => "the DAD wait never gives up", file => "internal/container/netattach/dad.go",
   from => "if now().After(deadline) {", to => "if deadline.IsZero() {",
   unit => "./internal/container/netattach", test => "TestWaitUsable" },
 { name => "the manager spawns without waiting for the addresses", file => "internal/container/manager/manager.go",
   from => "if w, ok := m.host.(AddrWaiter); ok {", to => "if w, ok := m.host.(AddrWaiter); ok && false {",
   unit => "./internal/container/manager", test => "TestAddressWaitIsOffTheLockAndGatesTheSpawn|TestAddressWaitStoppedOrFailedNeverSpawns" },
 { name => "a container stopped during the address wait spawns anyway", file => "internal/container/manager/manager.go",
   from => "|| !c.dad || c.dadGen != gen {", to => "|| gen < 0 {",
   unit => "./internal/container/manager", test => "TestAddressWaitIsOffTheLockAndGatesTheSpawn|TestAddressWaitStoppedOrFailedNeverSpawns" },
]
