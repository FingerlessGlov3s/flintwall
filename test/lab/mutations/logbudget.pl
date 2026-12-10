# Break checks for the per-source log budget (A-763, LOG-1). Unit tests only, so they run anywhere:
#   MUTATIONS=logbudget perl test/lab/mutate.pl
my $fw  = "internal/recon/fw";
my $nft = "internal/compile/nft";
[
 { name => "an IPv4 budget is per address, not per /24", file => "$nft/logbudget.go", unit => "./$nft",
   from => '4: "ip saddr and 255.255.255.0",', to => '4: "ip saddr and 255.255.255.255",',
   test => 'TestAPerSourceBudgetKeepsAnotherSourceInTheLog' },
 { name => "an IPv6 budget is per address, not per /64", file => "$nft/logbudget.go", unit => "./$nft",
   from => '6: "ip6 saddr and ffff:ffff:ffff:ffff::",', to => '6: "ip6 saddr and ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",',
   test => 'TestAPerSourceBudgetKeepsAnotherSourceInTheLog' },
 { name => "a rule's log=yes skips the budget", file => "internal/compile/nft/compile.go", unit => "./$nft",
   from => 'c.pairLog(pi, RowCounter(r.ID), "lbr_"+r.ID+"_"+pi.p.From+"."+pi.p.To, rate, c.ruleLogStmt(r, prefix), tag+":log-budget")', to => 'c.limitedLog(RowCounter(r.ID), rate, c.ruleLogStmt(r, prefix))',
   also => ['c.pairLog(pi, RowCounter(r.ID), "lbr_"+r.ID+"_"+p.From+"."+p.To, rate, c.ruleLogStmt(r, prefix), tag+":log-budget")', 'c.limitedLog(RowCounter(r.ID), rate, c.ruleLogStmt(r, prefix))'],
   test => 'TestAPerSourceBudgetKeepsAnotherSourceInTheLog' },
 { name => "a full set isn't counted", file => "$nft/logbudget.go", unit => "./$nft",
   from => 'ch.add(fmt.Sprintf("%s != @%s %s", key, set, c.counter(LogSetFull(base))), tag)', to => '',
   test => 'TestAFullBudgetSetIsCounted' },
 { name => "a network's budget is never forgotten", file => "$nft/logbudget.go", unit => "./$nft",
   from => 'SourceBudgetTimeout = "60s"', to => 'SourceBudgetTimeout = "600s"',
   test => 'TestAFullBudgetSetIsCounted' },
 { name => "the default burst is the shared limit's", file => "$nft/logbudget.go", unit => "./$nft",
   from => 'SourceBudgetBurst = 2', to => 'SourceBudgetBurst = 5',
   test => 'TestABudgetsLinesAndCounters' },
 { name => "a new budget keeps the old set", file => "$nft/logbudget.go", unit => "./$nft",
   from => 'return fmt.Sprintf("ls_%s.%s_%s_v%d", p.From, p.To, strings.NewReplacer("/", "p", ":", "b").Replace(budget), fam)', to => 'return fmt.Sprintf("ls_%s.%s_v%d", p.From, p.To, fam)',
   test => 'TestABudgetsLinesAndCounters' },
 { name => "status counts each listing as one network", file => "$fw/views.go", unit => "./$fw",
   from => 'n += len(it.Set.Elem)', to => 'n++',
   test => 'TestCountSetElements' },
]
