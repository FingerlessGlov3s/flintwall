# Break checks for the commit's max-impact hold (A-4420): the core refuses a commit whose plan goes above the class it
# was held to, the REST body and the CLI word carry it, and the refusal says nothing was applied. Run with
# MUTATIONS=m8frace perl test/lab/mutate.pl. All run as Go unit tests, with no VM.
[
 { name => "the core ignores the limit", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'rep.Impact.Max > *req.MaxImpact {', to => 'rep.Impact.Max > schema.Recreate {',
   test => 'TestMaxImpactRefusesAPlanAboveIt|TestMaxImpactHoldsAgainstACommitLandingBetweenDryRunAndCommit' },
 { name => "a plan at the limit is refused too", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'rep.Impact.Max > *req.MaxImpact {', to => 'rep.Impact.Max >= *req.MaxImpact {',
   test => 'TestMaxImpactRefusesAPlanAboveIt|TestMaxImpactHoldsAgainstACommitLandingBetweenDryRunAndCommit' },
 { name => "a refused commit goes on to apply", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'rep.Problems = append(rep.Problems, impactProblem(rep.Impact.Max, *req.MaxImpact))', to => 'rep.Problems = append(rep.Problems, impactProblem(rep.Impact.Max, *req.MaxImpact)); rep.Status = StatusOK',
   test => 'TestMaxImpactRefusesAPlanAboveIt|TestMaxImpactHoldsAgainstACommitLandingBetweenDryRunAndCommit' },
 { name => "the refusal does not say nothing was applied", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => ' it was held to, so nothing was applied: "', to => ' it was held to: "',
   test => 'TestMaxImpactRefusesAPlanAboveIt' },
 { name => "the REST body drops max-impact", file => "internal/api/api.go", unit => "./internal/api",
   from => 'req.MaxImpact = &im', to => '_ = im',
   test => 'TestCommitMaxImpact' },
 { name => "the CLI drops max-impact", file => "internal/cli/rootcmds.go", unit => "./internal/cli",
   from => 'body["max-impact"] = val', to => '_ = val',
   test => 'TestCommitMaxImpact' },
]
