# Break checks for where a match can be true (A-4760 to A-4768): the reach table's checks, the form's
# conditions, the probe text, the version 5 migration and the upgrade's notice.
# Run with MUTATIONS=m8rulefields perl test/lab/mutate.pl
# All unit: no VM.
[
 { name => "a moved flow's established packets are never seen", file => "internal/schema/firewall/reach.go", unit => "./internal/schema/firewall",
   from => 'Established: !origAll || !replyAll,', to => 'Established: true || origAll,',
   test => 'TestReachPairSettings' },
 { name => "a reply is always seen", file => "internal/schema/firewall/reach.go", unit => "./internal/schema/firewall",
   from => 'Reply:       !replyAll,', to => 'Reply:       true,',
   test => 'TestReachPairSettings' },
 { name => "a track=no rule below doesn't count", file => "internal/schema/firewall/reach.go", unit => "./internal/schema/firewall",
   from => 'if slices.Contains(RowPairs(c, r), p) {', to => 'if false && slices.Contains(RowPairs(c, r), p) {',
   test => 'TestReachPairSettings' },
 { name => "every ICMP type starts a connection", file => "internal/schema/migrate_v5.go", unit => "./internal/schema/firewall",
   from => 'return t == "echo-request" || t == "timestamp-request"', to => 'return true || t == "timestamp-request"',
   test => 'TestReachNeverIsRefused|TestEachCodeFiresAndHasANearMiss' },
 { name => "a MAC on the box's own traffic is taken", file => "internal/schema/firewall/validate.go", unit => "./internal/schema/firewall",
   from => 'if !c.Row.Get("src-mac-address").IsZero() {
			c.Error("E-FW-96", "src-mac-address", "never", "src-mac-address can never be true for the box', to => 'if false {
			c.Error("E-FW-96", "src-mac-address", "never", "src-mac-address can never be true for the box',
   test => 'TestReachNeverIsRefused' },
 { name => "srcnat offered on a rule to self", file => "internal/schema/firewall/when.go", unit => "./internal/schema/firewall",
   from => 'schema.OptionWhenIsNotOwn(&Rule, "connection-nat-state", "to", self, "srcnat")', to => '',
   test => 'TestFormHidesUnreachable' },
 { name => "the probe text is not the compiler's", file => "internal/compile/nft/probe.go", unit => "./internal/compile/nft",
   from => 'map[string]string{"srcnat": "snat", "dstnat": "dnat"}[value]', to => 'map[string]string{"srcnat": "dnat", "dstnat": "snat"}[value]',
   test => 'TestProbeTextIsTheCompilers' },
 { name => "the upgrade keeps a never-matching row on", file => "internal/schema/migrate_v5.go", unit => "./internal/compile/nft",
   from => 'r.disable(strings.Join(notes, "; "))', to => '_ = notes',
   test => 'TestUpgradeToV5KeepsTheRuleset' },
 { name => "the upgrade keeps an established NAT state", file => "internal/schema/migrate_v5.go", unit => "./internal/schema",
   from => 'keep("connection-state", func(s string) bool { return s == "new" || s == "related" }', to => 'keep("connection-state", func(s string) bool { return true }',
   test => 'TestMigrateV5Rows' },
 { name => "the upgrade forgets the rename", file => "internal/schema/migrate_v5.go", unit => "./internal/schema",
   from => 'var renamesV5 = []rename{{Path: "/firewall/rule", Field: "log-connection", To: "record-connections"}}', to => 'var renamesV5 = []rename{}',
   test => 'TestMigrateV5Rows' },
 { name => "no notice for a row the upgrade disabled", file => "internal/schema/firewall/reach.go", unit => "./internal/compile/nft",
   from => 'c.Row.Get("disabled").Bool() && strings.HasPrefix(cm, UpgradeNote)', to => 'false && strings.HasPrefix(cm, UpgradeNote)',
   test => 'TestUpgradeToV5KeepsTheRuleset' },
]
