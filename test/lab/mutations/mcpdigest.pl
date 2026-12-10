# Break checks for what a commit expects (A-5720, MCP-6): the engine compares the candidate digest and the running
# revision the client looked at inside the commit under its locks, REST carries them, and the MCP confirm flow sends
# what the user confirmed. Run with MUTATIONS=mcpdigest perl test/lab/mutate.pl. All run as Go unit tests, with no VM.
[
 { name => "the in-lock digest comparison is dropped", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'if req.ExpectDigest != "" && req.ExpectDigest != rep.Digest {', to => 'if false {',
   test => 'TestExpectDigestRefusesAChangedCandidate|TestExpectDigestHoldsInsideTheCommit|TestExpectDigestUnderConcurrentEdits' },
 { name => "the digest is compared before the commit, as a separate step", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'if req.ExpectDigest != "" && req.ExpectDigest != rep.Digest {', to => 'if false {',
   also => [ "\tif err := e.acquire(ctx); err != nil {\n\t\treturn nil, err\n\t}\n\tdefer e.release()",
             "\tif info, err := e.CandidateInfoOf(req.Actor, req.Candidate); err == nil && req.ExpectDigest != \"\" && info.Digest != req.ExpectDigest {\n" .
             "\t\treturn &Report{Status: StatusRefused, Problems: []schema.Problem{candidateChanged(info.Digest)}}, nil\n\t}\n" .
             "\tif err := e.acquire(ctx); err != nil {\n\t\treturn nil, err\n\t}\n\tdefer e.release()" ],
   test => 'TestExpectDigestHoldsInsideTheCommit' },
 { name => "the in-lock revision comparison is dropped", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'if req.ExpectRevision == nil || *req.ExpectRevision == rev {', to => 'if true {',
   test => 'TestExpectRevisionRefusesALandedCommit|TestExpectRevisionIsComparedUnderTheLock' },
 { name => "the revision is compared before the commit lock is taken", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => 'if pr := expectProblem(req, rev); pr != nil {', to => 'if pr := expectProblem(req, rev); false && pr != nil {',
   also => [ "\tif err := e.acquire(ctx); err != nil {\n\t\treturn nil, err\n\t}\n\tdefer e.release()",
             "\tif r, _ := e.Running(); expectProblem(req, r) != nil {\n" .
             "\t\treturn &Report{Status: StatusRefused, Problems: []schema.Problem{*expectProblem(req, r)}}, nil\n\t}\n" .
             "\tif err := e.acquire(ctx); err != nil {\n\t\treturn nil, err\n\t}\n\tdefer e.release()" ],
   test => 'TestExpectRevisionIsComparedUnderTheLock' },
 { name => "a refused digest goes on to apply", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "\t\t\tc.mu.Unlock()\n\t\t\trep.Status = StatusRefused\n\t\t\trep.Problems = []schema.Problem{candidateChanged(rep.Digest)}\n\t\t\treturn p, rep\n",
   to => "\t\t\trep.Problems = []schema.Problem{candidateChanged(rep.Digest)}\n",
   test => 'TestExpectDigestRefusesAChangedCandidate|TestExpectDigestHoldsInsideTheCommit' },
 { name => "the REST commit drops expect-digest", file => "internal/api/api.go", unit => "./internal/api",
   from => 'ExpectDigest: body.ExpectDigest, ExpectRevision: body.ExpectRevision}', to => 'ExpectRevision: body.ExpectRevision}',
   test => 'TestCommitExpect' },
 { name => "the REST rollback drops expect-revision", file => "internal/api/api.go", unit => "./internal/api",
   from => 'DryRun: body.DryRun, ExpectRevision: body.ExpectRevision}', to => 'DryRun: body.DryRun}',
   test => 'TestCommitExpect' },
 { name => "the MCP commit does not send what was confirmed", file => "internal/mcp/confirm.go", unit => "./internal/mcp",
   from => 'run: func() proto.ToolResult { return result(send(false, &x)) },', to => 'run: func() proto.ToolResult { return result(send(false, nil)) },',
   test => 'TestCommitConfirmHoldsInTheWindow|TestConfirmHoldsAgainstACommitInTheWindow' },
 { name => "the MCP rollback does not send the revision confirmed", file => "internal/mcp/confirm.go", unit => "./internal/mcp",
   from => 'run: func() proto.ToolResult { return result(send(false, &latest)) },', to => 'run: func() proto.ToolResult { return result(send(false, nil)) },',
   test => 'TestConfirmHoldsAgainstACommitInTheWindow' },
 { name => "the MCP confirmation does not bind the digest (the early check is gone)", file => "internal/mcp/confirm.go", unit => "./internal/mcp",
   from => 'context: digest("commit", d, fmt.Sprint(x.revision)),', to => 'context: digest("commit", d[:0], fmt.Sprint(x.revision)),',
   test => 'TestCommitConfirmRefusesAChangeBeforeTheRetry|TestCommitConfirmFlow' },
]
