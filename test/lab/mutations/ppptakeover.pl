# Break checks for a restarted core taking over a running pppd. Run with
# MUTATIONS=ppptakeover perl test/lab/mutate.pl. All but the last run as unit tests; the last is a
# lab test and needs VM=root@<net VM>.
[
 { name => "a takeover ignores the saved attempt", file => "internal/recon/ppp/ppp.go", unit => "./internal/recon/ppp",
   from => "if rec.Att != nil {", to => "if false {",
   test => 'TestTakeoverKeepsWhatWasNegotiatedAfterTheLogIsTrimmed' },
 { name => "the attempt is never kept in the record", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "if !force && reflect.DeepEqual(rec.Att, snap) {", to => "if !force && reflect.DeepEqual(rec.Att, rec.Att) {",
   test => 'TestTakeoverKeepsWhatWasNegotiatedAfterTheLogIsTrimmed' },
 { name => "the hooks don't stand in for IPv6CP", file => "internal/recon/ppp/ppp.go", unit => "./internal/recon/ppp",
   from => 'if rec.Env["LLREMOTE"] != "" {', to => "if false {",
   test => 'TestTakeoverWithoutASavedAttemptReadsTheHooks' },
 { name => "the hooks always stand in for IPv6CP", file => "internal/recon/ppp/ppp.go", unit => "./internal/recon/ppp",
   from => 'if rec.Env["LLREMOTE"] != "" {', to => "if true {",
   test => 'TestTakeoverWithoutASavedAttemptReadsTheHooks' },
 { name => "a long line is held whole", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "for err == bufio.ErrBufferFull {", to => "for false {",
   test => 'TestReadLineIsBounded' },
 { name => "the snapshot loses what the peer acked", file => "internal/recon/ppp/parse.go", unit => "./internal/recon/ppp",
   from => "n.OurAck, n.PeerAck = copyAck(a.ourAck), copyAck(a.peerAck)", to => "n.OurAck, n.PeerAck = nil, copyAck(a.peerAck)",
   test => 'TestAttemptSnapshotKeepsHalfSeenState' },
 { name => "a settled session is polled at the close pace", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "	return followSlow
}", to => "	return followFast
}",
   test => 'TestFollowPace' },
 { name => "a negotiating protocol doesn't hold the close pace", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "mid(a.IPv6CP) ||", to => "false ||",
   test => 'TestFollowPace' },
 { name => "a stop doesn't hold the close pace", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "if a == nil || stopping {", to => "if a == nil {",
   test => 'TestFollowPace' },
 { name => "the lab takeover ignores the saved attempt", file => "internal/recon/ppp/ppp.go",
   from => "if rec.Att != nil {", to => "if false {",
   test => 'TestPPPoETakeoverAfterTheLogIsTrimmed' },
]
