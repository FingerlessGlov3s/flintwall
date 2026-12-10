# Break checks for the addons. Run with MUTATIONS=p6addon perl test/lab/mutate.pl
# All of them run as unit tests, so no VM is needed.
[
 { name => "a refused port is held for good", file => "addons/port-mapping/instance/instance.go", unit => "./addons/port-mapping/instance",
   from => 'in.refused[k] = in.now().Add(RefusalHold)', to => 'in.refused[k] = in.now().Add(1000000 * time.Hour)',
   test => 'TestRefusedPortIsFreedWhenTheReasonGoes' },
 { name => "an owed entry's clash marks the port", file => "addons/port-mapping/instance/instance.go", unit => "./addons/port-mapping/instance",
   from => 'if len(in.st.Owed) > 0 { // the clash may be our own', to => 'if false { // the clash may be our own',
   test => 'TestOwnOwedEntryIsNotThePortsRefusal' },
 { name => "an owed withdraw is not tried before a publish", file => "addons/port-mapping/instance/instance.go", unit => "./addons/port-mapping/instance",
   from => 'if len(in.st.Owed) > 0 { // retry first', to => 'if false { // retry first',
   test => 'TestOwnOwedEntryIsNotThePortsRefusal' },
 { name => "a refusal never ends", file => "addons/port-mapping/instance/instance.go", unit => "./addons/port-mapping/instance",
   from => 'if !now.Before(until) {', to => 'if now.IsZero() && until.IsZero() {',
   test => 'TestRefusedPortIsFreedWhenTheReasonGoes' },
 { name => "an automatic tunnel port is not reserved", file => "internal/recon/netdev/sysctl.go", unit => "./internal/recon/netdev",
   from => 'w.Enabled() && w.Get("listen-port").IsWord("auto")', to => 'false && w.Get("listen-port").IsWord("auto")',
   test => 'TestAutoListenPortIsReserved' },
 { name => "a disabled tunnel's automatic port is reserved", file => "internal/recon/netdev/sysctl.go", unit => "./internal/recon/netdev",
   from => 'w.Enabled() && w.Get("listen-port").IsWord("auto")', to => 'w.Get("listen-port").IsWord("auto")',
   test => 'TestAutoListenPortIsReserved' },
 { name => "a change of signer drops the account warning", file => "internal/addon/host/host.go", unit => "./internal/addon/host",
   from => ' && signerChanged(r.Signer, p.Signer) == "" {', to => ' {',
   test => 'TestAccountWarningStaysWhenTheSignerChanges' },
 { name => "a chunked addon body is not bounded", file => "internal/addon/apisock/apisock.go", unit => "./internal/addon/apisock",
   from => 'r.Body = http.MaxBytesReader(w, r.Body, MaxBody)', to => '_ = w',
   test => 'TestAddonBodyIsBounded' },
# The personal-write test is held by two layers (the route gate and the engine), so breaking one
# alone survives by design; no mutation lists a single one.
]
