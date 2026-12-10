# Break checks for the WAN fixes, go-l2tp patch 13. Loaded by
# test/lab/mutate.pl. The library's tests are Linux only: run on a Linux VM (ON_VM=1 elsewhere).
my $g = "-mod=mod github.com/katalix/go-l2tp/l2tp";
my $gf = "third_party/go-l2tp/l2tp";
return [
 { name => "the receive queue reads only its head again", file => "$gf/transport.go", unit => $g,
   from => 'm := xport.rxQueue[i] //', to => 'm := xport.rxQueue[0] //',
   test => 'TestAheadFrameDoesNotBlockTheQueue|TestFloodAheadIsBoundedAndCounted' },
 { name => "a frame far ahead of the window is queued", file => "$gf/rx_flintwall.go", unit => $g,
   from => "\tcase d < window:\n\t\treturn rxQueueIt", to => "\tcase d < 0x8000:\n\t\treturn rxQueueIt",
   test => 'TestRxClassify|TestFloodAheadIsBoundedAndCounted' },
 { name => "the receive queue has no cap and keeps repeats", file => "$gf/rx_flintwall.go", unit => $g,
   from => 'if len(xport.rxQueue) >= int(window) || xport.rxQueued(msg.ns()) {', to => 'if false {',
   test => 'TestAdmitRxHoldsEachNsOnce' },
 { name => "a frame for another tunnel is kept", file => "$gf/transport.go", unit => $g,
   from => 'ok && !xport.frameForThisTunnel(false, uint32(v2.Tid())) {', to => 'ok && false {',
   test => 'TestFrameForAnotherTunnelIsDropped' },
 { name => "a Message Type AVP is not checked to decode", file => "$gf/rx_flintwall.go", unit => $g,
   from => 'if _, err := avps[0].decodeMsgType(); err != nil {', to => 'if _, err := avps[0].decodeMsgType(); false && err != nil {',
   test => 'TestBadMessageTypeAVPIsRefusedByTheParser|TestBadMessageTypeAVPDoesNotFailTheTransport' },
 { name => "an unknown mandatory AVP does not end the tunnel", file => "$gf/transport.go", unit => $g,
   from => 'if errors.As(err, &mf) {
				close(xport.nrChan)', to => 'if _ = mf; false {
				close(xport.nrChan)',
   test => 'TestUnknownMandatoryAVPEndsTheTunnelOnlyAfterTheChecks' },
 { name => "an unknown mandatory AVP ends the tunnel whatever its tunnel id or Ns", file => "$gf/rx_flintwall.go", unit => $g,
   from => "\treturn e.ns == nr\n", to => "\t_ = nr\n\treturn true\n",
   test => 'TestUnknownMandatoryAVPEndsTheTunnelOnlyAfterTheChecks' },
 { name => "the mandatory fault skips the tunnel id check", file => "$gf/rx_flintwall.go", unit => $g,
   from => 'if !e.haveHeader || !xport.frameForThisTunnel(e.v3, e.tid) {', to => 'if !e.haveHeader {',
   test => 'TestUnknownMandatoryAVPEndsTheTunnelOnlyAfterTheChecks' },
];
