# Break checks for the Firewall window's History and the rules' last hit (A-4721, A-4722, A-4800 to A-4809). Run
# with MUTATIONS=history perl test/lab/mutate.pl. Unit tests only, run here.
[
 { name => "a logged connection's line is a row of its own", file => "internal/fwhist/fwhist.go", unit => "./internal/fwhist",
   from => '			if Matches(r, l) {
				fold(r, l)
				folded = true
				break
			}', to => '			if false && Matches(r, l) {
				fold(r, l)
				folded = true
				break
			}',
   test => 'TestMergeOneRowPerDecision' },
 { name => "a line of another rule is folded into a record", file => "internal/fwhist/fwhist.go", unit => "./internal/fwhist",
   from => '	if l.F["rule"] != str(row["rule"]) {
		return false
	}', to => '',
   test => 'TestMergeOneRowPerDecision' },
 { name => "a line outside the time window is folded", file => "internal/fwhist/fwhist.go", unit => "./internal/fwhist",
   from => 'return !l.Time.Before(t.Add(-before)) && !l.Time.After(t.Add(after))', to => 'return !l.Time.Before(t.Add(-before*1000)) && !l.Time.After(t.Add(after*1000))',
   test => 'TestMergeOneRowPerDecision' },
 { name => "an end record is not folded into its start", file => "internal/fwhist/fwhist.go", unit => "./internal/fwhist",
   from => '			if e, ok := ends[str(r["connection-id"])+"|"+str(r["time"])]; ok {', to => '			if e, ok := ends["x"]; ok {',
   test => 'TestMergeOneRowPerDecision' },
 { name => "an open connection is not marked", file => "internal/fwhist/fwhist.go", unit => "./internal/fwhist",
   from => '					row["state"] = StateOpen', to => '					row["state"] = StateEnded',
   test => 'TestOpenAndAge' },
 { name => "a connection not known to be open is said ended", file => "internal/fwhist/fwhist.go", unit => "./internal/fwhist",
   from => '				} else if known {
					row["state"] = StateEnded', to => '				} else {
					row["state"] = StateEnded',
   test => 'TestOpenAndAge' },
 { name => "a packet-only line is said a denied attempt", file => "internal/fwhist/fwhist.go", unit => "./internal/fwhist",
   from => '	if l.Packet() {
		kind = KindPacket
	}', to => '',
   test => 'TestMergeOneRowPerDecision' },
 { name => "a page's rows near a short read are kept, not left to the next page", file => "internal/fwhist/page.go", unit => "./internal/fwhist",
   from => '			if !low.IsZero() && t.Before(low.Add(Margin)) {', to => '			if false {',
   test => 'TestPageEdgeKeepsPartnersTogether|TestPageCursorAcrossSources' },
 { name => "a page does not read past its upper edge", file => "internal/fwhist/page.go", unit => "./internal/fwhist",
   from => '		readUntil = until.Add(Margin)', to => '		readUntil = until',
   test => 'TestPageEdgeKeepsPartnersTogether' },
 { name => "the kind filter's allowed is any decision allowed", file => "internal/fwhist/page.go", unit => "./internal/fwhist",
   from => '					ok = ok || str(row["kind"]) == KindConnection', to => '					ok = ok || str(row["decision"]) == Allowed',
   test => 'TestPageFilters' },
 { name => "the live tail sends a line before its record could come", file => "internal/fwhist/live.go", unit => "./internal/fwhist",
   from => '	if l.Packet() && l.Action() != "accept" {', to => '	if true {',
   test => 'TestLiveTail' },
 { name => "the live tail sends a retransmit's line again", file => "internal/fwhist/live.go", unit => "./internal/fwhist",
   from => '			if was {
				return nil
			}', to => '			if false && was {
				return nil
			}',
   test => 'TestLiveTail' },
 { name => "the connection log's read for the History ignores its range", file => "internal/recon/fw/history.go", unit => "./internal/recon/fw",
   from => 'return !t.IsZero() && (q.From.IsZero() || !t.Before(q.From)) && (q.Until.IsZero() || !t.After(q.Until))', to => 'return !t.IsZero()',
   test => 'TestHistoryRecords' },
 { name => "the connection log's read counts records its filter leaves out", file => "internal/recon/fw/history.go", unit => "./internal/recon/fw",
   from => '		if q.Keep != nil && !q.Keep(r) {
			continue
		}', to => '',
   test => 'TestHistoryRecords' },
 { name => "a held denied attempt is a second row beside its written line", file => "internal/recon/fw/history.go", unit => "./internal/recon/fw",
   from => '		if seen[r.Sequence] {
			continue
		}', to => '',
   test => 'TestHistoryRecords' },
 { name => "a counter that moved does not set the last hit", file => "internal/recon/fw/lasthit.go", unit => "./internal/recon/fw",
   from => '		case p > h.packets:
			h.last, h.within = now, now.Sub(h.read)', to => '		case p > h.packets:',
   test => 'TestLastHitWatch' },
 { name => "a reset counter keeps its old watch", file => "internal/recon/fw/lasthit.go", unit => "./internal/recon/fw",
   from => '		case p < h.packets:', to => '		case false:',
   test => 'TestLastHitWatch' },
 { name => "a counter with packets at the first read is said never hit", file => "internal/recon/fw/lasthit.go", unit => "./internal/recon/fw",
   from => 'before: p > 0}', to => 'before: false}',
   test => 'TestLastHitWatch' },
 { name => "a gone counter is kept", file => "internal/recon/fw/lasthit.go", unit => "./internal/recon/fw",
   from => '				delete(w.m, name)', to => '				_ = name',
   test => 'TestLastHitWatch' },
 { name => "a subscriber who may not read the log is sent the line rows", file => "internal/commit/pushhistory.go", unit => "./internal/commit",
   from => '					if lines {
						s.rows = append(s.rows, full[i])
					} else {', to => '					if true {
						s.rows = append(s.rows, full[i])
					} else {',
   test => 'TestPushHistoryTail' },
 { name => "a subscriber who may not read the log is sent the log text", file => "internal/commit/pushhistory.go", unit => "./internal/commit",
   from => '				case recs:
					s.rows = append(s.rows, bare[i])', to => '				case recs:
					s.rows = append(s.rows, full[i])',
   test => 'TestPushHistoryTail' },
 { name => "two subscribers of one filter get two follows", file => "internal/commit/pushhistory.go", unit => "./internal/commit",
   from => '	h := r.hists[req.Query]', to => '	var h *histFollow',
   test => 'TestPushHistoryTail' },
]
