# Break checks for a reconcile pass that carries on past a failed subsystem (A-1358, A-1470 to A-1474).
# The unit ones need no VM. The last two run the lab test on a net VM:
#   MUTATIONS=reconcile VM=root@<address> SSH=... SCP=... DIR=/root/fw-<yours> perl test/lab/mutate.pl
my $r = "internal/recon/recon.go";
my $rc = "internal/commit/reconcile.go";
[
 # The graph's carry-on apply.
 { name => "what follows a failure isn't skipped", file => $r, unit => "./internal/recon",
   from => 'if _, ok := blocked[f]; !ok && f != name {', to => 'if false {',
   test => 'TestReconcileCarriesOnPastAFailure' },
 { name => "a failure's leaders' removals aren't held back", file => $r, unit => "./internal/recon",
   from => 'for _, l := range g.leaders(name) {', to => 'for _, l := range []string(nil) {',
   test => 'TestReconcileSkipsAlongBeforeAndHoldsLeadersRemovals' },
 { name => "what a failed op makes or destroys is not skipped", file => $r, unit => "./internal/recon",
   from => 'roots = append(roots, r.Subsystem)', to => '_ = r',
   test => 'TestReconcileSkipsWhatAFailedOpMakesOrDestroys' },
 { name => "a skip isn't said", file => $r, unit => "./internal/recon",
   from => "if n > 0 {\n\t\t\tpe.Skipped = append(", to => "if false {\n\t\t\tpe.Skipped = append(",
   test => 'TestReconcileAccountsForEveryPart' },
 { name => "the error leaves the skips out", file => $r, unit => "./internal/recon",
   from => 'for _, s := range e.Skipped {', to => 'for _, s := range e.Skipped[:0] {',
   test => 'TestReconcileAccountsForEveryPart' },
 { name => "an independent removal in what is skipped doesn't run", file => $r, unit => "./internal/recon",
   from => 'if err := run(name, "reverse", indep); err != nil {', to => 'if err := run(name, "reverse", nil); err != nil {',
   test => 'TestReconcileRunsIndependentRemovalsInWhatItSkips' },
 { name => "a pass out of time carries on regardless", file => $r, unit => "./internal/recon",
   from => 'case ended != nil:', to => 'case false:',
   test => 'TestReconcileOutOfTimeSaysWhatItDidntReach' },
 # A commit's apply must not carry on.
 { name => "a commit carries on past a failure", file => $r, unit => "./internal/commit",
   from => '_, err := g.apply(ctx, p, probe, stopAtFailure)', to => '_, err := g.ApplyReconcile(ctx, p, probe)',
   test => 'TestACommitStillStopsAtTheFirstFailure' },
 { name => "a commit carries on past a failure, seen in the graph", file => $r, unit => "./internal/recon",
   from => '_, err := g.apply(ctx, p, probe, stopAtFailure)', to => '_, err := g.ApplyReconcile(ctx, p, probe)',
   test => 'TestReconcileCarriesOnPastAFailure' },
 # The engine's reconcile.
 { name => "a reconcile stops at the first failure", file => $rc, unit => "./internal/commit",
   from => 'alone, err := e.graph.ApplyReconcile(actx, plan, nil)', to => 'alone, err := e.graph.ApplyRestore(actx, plan, nil)',
   test => 'TestAReconcileCarriesOnPastAFailedSubsystem' },
 { name => "the reconcile alarm is cleared after a failure", file => $rc, unit => "./internal/commit",
   from => 'if applyErr == nil {', to => 'if true {',
   test => 'TestAReconcileCarriesOnPastAFailedSubsystem' },
 { name => "a skipped subsystem held closed is let go", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'alone[name] == nil && !skipped[name] {', to => 'alone[name] == nil {',
   test => 'TestASkippedSubsystemHeldClosedStaysSo' },
 # On the lab: a blocklist zone unbound refuses.
 { name => "a reconcile stops at the refused zone, on the lab", file => $rc,
   from => 'alone, err := e.graph.ApplyReconcile(actx, plan, nil)', to => 'alone, err := e.graph.ApplyRestore(actx, plan, nil)',
   test => 'TestReconcileCarriesOnPastARefusedBlocklistZone' },
 { name => "the repair answer leaves out what failed, on the lab", file => $rc,
   from => "if pe != nil {\n\t\t\tout[", to => "if false {\n\t\t\tout[",
   test => 'TestReconcileCarriesOnPastARefusedBlocklistZone' },
]
