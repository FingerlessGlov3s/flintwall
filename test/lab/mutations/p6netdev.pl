# Break checks for the fixes. Run with MUTATIONS=p6netdev perl test/lab/mutate.pl. The unit ones need
# no VM except where the package builds only on Linux (the L2TP dialer): set VM= for those.
[
 { name => "a stuck L2TP close leaves the socket bound", file => "internal/recon/l2tp/l2tp.go", unit => "./internal/recon/l2tp",
   from => "\t\tcloseSocket(tun)\n\t}\n}", to => "\t\t_ = tun\n\t}\n}",
   test => 'TestAStuckCloseClosesTheSocketFromOutside' },
 { name => "a pinned ipv6-mtu still lets advertisements set the MTU", file => "internal/recon/netdev/sysctl.go", unit => "./internal/recon/netdev",
   from => "raMTUFollows := r == nil || r.Get(\"mtu\").IsZero()", to => "raMTUFollows := true",
   test => 'TestAPinnedIPv6MTUTurnsTheAdvertisedMTUOff' },
 { name => "a PPP client's accept-ra overrides a pinned ipv6-mtu", file => "internal/recon/netdev/sysctl.go", unit => "./internal/recon/netdev",
   from => "v[k] = b01(ra && !(f == \"accept-ra-mtu\" && !row.Get(\"mtu\").IsZero()))", to => "v[k] = b01(ra)",
   test => 'TestAPinnedIPv6MTUHoldsOnAPPPInterface' },
 { name => "a where on status picks rows when the status could not be read", file => "internal/cli/rows.go", unit => "./internal/cli",
   from => "if err := c.fillStatus(o, rows); err != nil {
				return nil, nil, err
			}", to => "if err := c.fillStatus(o, rows); err != nil && false {
				return nil, nil, err
			}",
   test => 'TestAFailedStatusListingIsSaid' },
 { name => "a print where on status goes on without the status", file => "internal/cli/print.go", unit => "./internal/cli",
   from => "if statusGap != nil && needsStatus(o, p.where) {", to => "if statusGap != nil && false {",
   test => 'TestAFailedStatusListingIsSaid' },
 { name => "print status says nothing of a status it could not read", file => "internal/cli/print.go", unit => "./internal/cli",
   from => "	if statusGap != nil {
		fmt.Fprintf(c.errw", to => "	if statusGap != nil && false {
		fmt.Fprintf(c.errw",
   test => 'TestAFailedStatusListingIsSaid' },
 { name => "rows answered with problems are taken for rows with no status", file => "internal/cli/rows.go", unit => "./internal/cli",
   from => "case len(row.Problems) > 0:", to => "case len(row.Problems) > 0 && false:",
   test => 'TestAFailedStatusListingIsSaid' },
 { name => "a failed listing request is taken for no rows", file => "internal/cli/rows.go", unit => "./internal/cli",
   from => "	if !r.OK() {
		return nil, nil, fromResponse(r)
	}", to => "	if !r.OK() {
		return nil, nil, nil
	}",
   test => 'TestAFailedStatusListingIsSaid' },
 { name => "a candidate's missing row lets a dead WAN go", file => "internal/recon/netdev/rules.go", unit => "./internal/recon/netdev",
   from => "		return running[n]
	})", to => "		return false
	})",
   test => 'TestACandidateWithoutTheRowDoesNotForgetADeadWAN' },
 { name => "a stopping client's loop spins on the done context", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "			done = nil
", to => "			_ = done
",
   test => 'TestAStoppingClientIsFollowedAtThePace' },
 { name => "the saved attempt is written for every change", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "if now := s.now(); !force && now.Sub(c.attSavedAt) < attSaveEvery {", to => "if now := s.now(); false && !force && now.Sub(c.attSavedAt) < attSaveEvery {",
   test => 'TestARenegotiatingPeerDoesNotMakeAWriteForEachPoll' },
 { name => "a forced save of the attempt is held back too", file => "internal/recon/ppp/supervisor.go", unit => "./internal/recon/ppp",
   from => "if now := s.now(); !force && now.Sub(c.attSavedAt) < attSaveEvery {", to => "if now := s.now(); now.Sub(c.attSavedAt) < attSaveEvery {",
   test => 'TestARenegotiatingPeerDoesNotMakeAWriteForEachPoll' },
 { name => "a second tether row switches a phone another row has", file => "internal/recon/netdev/tether.go", unit => "./internal/recon/netdev",
   from => "if a.deviceClaimed(d.Port) {", to => "if false {",
   test => 'TestASecondTetherRowDoesNotSwitchAPhoneAnotherRowHas' },
 { name => "a phone under an absent port's name is not let go of", file => "internal/recon/netdev/tether.go", unit => "./internal/recon/netdev",
   from => "func (a *LinksActual) unmatchedTether(l *LinkSpec) (LinkInfo, bool) {
	li, ok", to => "func (a *LinksActual) unmatchedTether(l *LinkSpec) (LinkInfo, bool) {
	if l.Tether == nil {
		return LinkInfo{}, false
	}
	li, ok",
   test => 'TestAPhoneUnderAnAbsentPortsNameIsLetGo' },
 { name => "a client raises a phone no tether row has", file => "internal/recon/dhcp/dhcp.go", unit => "./internal/recon/dhcp",
   from => "if !in.Tether && s.o.Unclaimed != nil &&", to => "if false && !in.Tether && s.o.Unclaimed != nil &&",
   test => 'TestAClientDoesNotRaiseAPhoneNoTetherRowHas' },
 { name => "a tether row's own client is held back as unclaimed", file => "internal/recon/dhcp/dhcp.go", unit => "./internal/recon/dhcp",
   from => "if !in.Tether && s.o.Unclaimed != nil &&", to => "if s.o.Unclaimed != nil &&",
   test => 'TestAClientDoesNotRaiseAPhoneNoTetherRowHas' },
 { name => "a disabled tether row claims its name", file => "internal/recon/netdev/tether_sysfs.go", unit => "./internal/recon/netdev",
   from => "r.Get(\"name\").Str() == name && !r.Get(\"disabled\").Bool()", to => "r.Get(\"name\").Str() == name",
   test => 'TestUnclaimedTetherIsAPhoneNoEnabledRowHas' },
 { name => "a phone under no tether row's name is claimed", file => "internal/recon/netdev/tether_sysfs.go", unit => "./internal/recon/netdev",
   from => "		}
	}
	return true
}", to => "		}
	}
	return false
}",
   test => 'TestUnclaimedTetherIsAPhoneNoEnabledRowHas' },
 { name => "a rule listing repeats the whole rule list in each row", file => "internal/recon/netdev/routes_linux.go", unit => "./internal/recon/netdev",
   from => "if sh.rows <= ruleListRows {", to => "if true {",
   test => 'TestARuleListingDoesNotRepeatTheWholeRuleListInEachRow' },
 { name => "a small rule listing loses the rule list", file => "internal/recon/netdev/routes_linux.go", unit => "./internal/recon/netdev",
   from => "if sh.rows <= ruleListRows {", to => "if sh.rows < 1 {",
   test => 'TestARuleListingDoesNotRepeatTheWholeRuleListInEachRow' },
 { name => "a failed rules read gives the rows no error", file => "internal/recon/netdev/routes_linux.go", unit => "./internal/recon/netdev",
   from => "		if err != nil {
			out[i].Err = err
			continue
		}
		out[i].Status, out[i].Err = s.ruleStatus(r, sh)", to => "		if err != nil {
			continue
		}
		out[i].Status, out[i].Err = s.ruleStatus(r, sh)",
   test => 'TestStatusListingHooksAnswerAsEachRowAskedAlone' },
 { name => "a failed routes read gives the rows no error", file => "internal/recon/netdev/routes_linux.go", unit => "./internal/recon/netdev",
   from => "		for i := range out {
			out[i].Err = err
		}
		return out", to => "		return out",
   test => 'TestStatusListingHooksAnswerAsEachRowAskedAlone' },
 { name => "a links listing answers the rows in the wrong order", file => "internal/recon/netdev/status_linux.go", unit => "./internal/recon/netdev",
   from => "out[i].Status, out[i].Err = s.statusIn(ctx, r, l)", to => "out[len(out)-1-i].Status, out[len(out)-1-i].Err = s.statusIn(ctx, r, l)",
   test => 'TestStatusListingHooksAnswerAsEachRowAskedAlone' },
 { name => "a pool row's host part is taken for the box's own address", file => "internal/recon/ppp/status.go", unit => "./internal/recon/ppp",
   from => "if a.Get(\"disabled\").Bool() || a.Get(\"from-pool\").Str() != \"\" {", to => "if a.Get(\"disabled\").Bool() {",
   test => 'TestOwnAddressesLeaveOutAPoolRowsHostPart' },
 { name => "each status request builds the held view for every row", file => "internal/recon/fw/views.go", unit => "./internal/recon/fw",
   from => "if l.heldFor != e {", to => "if true {",
   test => 'TestTwoListingsAtOnceBuildTheHeldViewOnceEach' },
 { name => "a timeout policy row reads the whole table for itself", file => "internal/recon/fw/views.go", unit => "./internal/recon/fw",
   from => "raw, err := l.actual(ctx)", to => "raw, err := s.Actual(ctx)",
   test => 'TestTimeoutListingReadsTheTableOnce' },
 { name => "each peer row dumps the tunnel for itself", file => "internal/recon/netdev/status_linux.go", unit => "./internal/recon/netdev",
   from => "if r, ok := l.wg[name]; ok {", to => "if r, ok := l.wg[name]; ok && false {",
   test => 'TestPeerListingDumpsTheTunnelOnce' },
 { name => "each bridge VLAN row reads the VLAN table for itself", file => "internal/recon/netdev/status_linux.go", unit => "./internal/recon/netdev",
   from => "if !l.bvlOK {", to => "if true {",
   test => 'TestBridgeVLANListingReadsTheTableOnce' },
]
