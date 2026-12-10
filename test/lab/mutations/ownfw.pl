# Break checks for the owner's firewall decisions: a hostname with no answer is decided by
# the rule's unresolved-hostname (A-2100 to A-2103). Loaded by test/lab/mutate.pl; MUTATIONS=ownfw runs
# only these. All are unit tests; the lab case is TestUnresolvedHostnameRuleSettingOnTheBox.
my $nft = "internal/compile/nft";
my $fwr = "internal/recon/fw";
return [
 { name => "ownfw: a default deny matches everything for a name with no answer", file => "$nft/match.go", unit => "./$fwr",
   from => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, \"unresolved-hostname\").Str() != \"match-everything\"",
   to => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, \"unresolved-hostname\").Str() == \"never\"",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: match-everything is ignored", file => "$nft/match.go", unit => "./$fwr",
   from => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, \"unresolved-hostname\").Str() != \"match-everything\"",
   to => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: a negated deny leaves the name out", file => "$nft/match.go", unit => "./$fwr",
   from => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, \"unresolved-hostname\").Str() != \"match-everything\"",
   to => "nothing := deny && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, \"unresolved-hostname\").Str() != \"match-everything\"",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: a missing feed beside a name lets a default deny match nothing", file => "$fwr/aliases.go", unit => "./$fwr",
   from => "				l.other = l.other || ml.other\n", to => "",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: a negated accept leaves the name out", file => "$nft/match.go", unit => "./$fwr",
   from => "			case neg || !st.Partial:\n				// A negated alias missing data", to => "			case !neg && !st.Partial:\n				// A negated alias missing data",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: the simulator ignores the setting", file => "$fwr/simulate.go", unit => "./$fwr",
   from => "nothing := deny && !neg && ans.HostsOnly && fwschema.Get(&fwschema.Rule, r, \"unresolved-hostname\").Str() != \"match-everything\"",
   to => "nothing := false",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: the simulator's lookup says nothing for a name with no answer", file => "$fwr/simulate.go", unit => "./$fwr",
   from => "if st.Unavailable && !st.Partial && !st.HostsOnly {", to => "if st.Unavailable && !st.Partial {",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: no status note for the default", file => "$nft/match.go", unit => "./$fwr",
   from => "	case nothing:\n		how = ", to => "	case nothing && false:\n		how = ",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: the note names no hostname", file => "$fwr/aliases.go", unit => "./$fwr",
   from => "				if !slices.Contains(l.hosts, k.host) {\n					l.hosts = append(l.hosts, k.host)", to => "				if false {\n					l.hosts = append(l.hosts, k.host)",
   test => 'TestUnresolvedHostnameRuleSetting' },
 { name => "ownfw: W-FW-71 never fires", file => "internal/schema/firewall/lint.go", unit => "./internal/schema/firewall",
   from => "		if act == \"accept\" || !positive {", to => "		if act == \"x\" && !positive {",
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "ownfw: W-FW-71 fires on a drop", file => "internal/schema/firewall/lint.go", unit => "./internal/schema/firewall",
   from => "		if act == \"accept\" || !positive {", to => "		if act != \"\" || !positive {",
   test => 'TestEachCodeFiresAndHasANearMiss' },
 { name => "ownfw: W-FW-71 counts a negated alias", file => "internal/schema/firewall/lint.go", unit => "./internal/schema/firewall",
   from => "if v := r.Get(f).Str(); v != \"\" && !strings.HasPrefix(v, \"!\") {", to => "if v := r.Get(f).Str(); v != \"\" {",
   test => 'TestEachCodeFiresAndHasANearMiss' },
 # On the lab VM (run-net-tests.sh): each value of the setting broken, in the kernel's own verdicts.
 { name => "ownfw lab: a default deny matches everything for a name with no answer", file => "$nft/match.go",
   from => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, \"unresolved-hostname\").Str() != \"match-everything\"",
   to => "nothing := false",
   test => 'TestUnresolvedHostnameRuleSettingOnTheBox' },
 { name => "ownfw lab: match-everything matches nothing", file => "$nft/match.go",
   from => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule && fw.Get(o, r, \"unresolved-hostname\").Str() != \"match-everything\"",
   to => "nothing := deny && !neg && st.HostsOnly && o == &fw.Rule",
   test => 'TestUnresolvedHostnameRuleSettingOnTheBox' },
 # A-2104: a zone change ends only the flows of the interfaces that moved.
 { name => "ownfw: no record above the offload line", file => "$nft/compile.go", unit => "./$nft",
   from => "		c.offloadRecord(p, ch, \"meta l4proto { tcp, udp } ct state established\"+pin+noOffload)
", to => "",
   test => 'TestOffloadRecordsItsInterfaces' },
 { name => "ownfw: the record isn't removed with its connection", file => "$nft/compile.go", unit => "./$nft",
   from => "meta nfproto ipv4 add @\"+OffloadRecords4+\" { ct id . ct original ip saddr . meta iif . meta oif ct count over 0 }", to => "meta nfproto ipv4 add @\"+OffloadRecords4+\" { ct id . ct original ip saddr . meta iif . meta oif }",
   test => 'TestOffloadRecordsItsInterfaces' },
 { name => "ownfw: a moved interface in a record keeps the flow", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "err == nil || n == \"\" || e.Moved[n] {", to => "err == nil || n == \"\" {",
   test => 'TestOffloadEndByInterface' },
 { name => "ownfw: an interface gone keeps the flow", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "err == nil || n == \"\" || e.Moved[n] {", to => "err != nil && (n == \"\" || e.Moved[n]) {",
   test => 'TestOffloadEndByInterface' },
 { name => "ownfw: another flow's record under the same id counts", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "		if r.Src != src {
			continue", to => "		if false {
			continue",
   test => 'TestOffloadEndByInterface' },
 { name => "ownfw: a flow with no record stays", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "	if !found {
		return \"no-record\"", to => "	if !found && false {
		return \"no-record\"",
   test => 'TestOffloadEndByInterface' },
 { name => "ownfw: unread records keep the flows", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "	case e.Records == nil:
		return \"records-unread\"", to => "	case e.Records == nil:
		return \"\"",
   test => 'TestOffloadEndByInterface' },
 { name => "ownfw: an interface newly zoned hasn't moved", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "	for i, z := range b {
		if a[i] != z {", to => "	for i, z := range b {
		if false && a[i] != z {",
   test => 'TestMovedInterfaces' },
 { name => "ownfw: with no earlier compile the purge still goes by interface", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "prev.ZoneIfs == nil {
		return nil, false", to => "prev.ZoneIfs == nil {
		return map[string]bool{\"-\": true}, true",
   test => 'TestPurgeEndsFlowsOfAZoneWhoseInterfacesChanged' },
 { name => "ownfw: a record's interfaces are read the wrong way round", file => "$fwr/offrec.go", unit => "./$fwr",
   from => "In: ifaceOfRecord(parts[2]), Out: ifaceOfRecord(parts[3])", to => "In: ifaceOfRecord(parts[3]), Out: ifaceOfRecord(parts[2])",
   test => 'TestParseOffloadRecords' },
 { name => "ownfw lab: the purge ends every flow of a changed zone", file => "$fwr/offrec.go",
   from => "	if !found {
		return \"no-record\"", to => "	if !found || true {
		return \"no-record\"",
   test => 'TestOffloadEndsWhenAnInterfaceChangesZone' },
 { name => "ownfw lab: the purge keeps the moved interface's flow", file => "$fwr/offrec.go",
   from => "err == nil || n == \"\" || e.Moved[n] {", to => "err == nil && n == \"x\" {",
   test => 'TestOffloadEndsWhenAnInterfaceChangesZone' },
];
