# Break checks for A-5735 and A-5736 (MCP-22): a port whose row is replaced in one commit keeps its record and
# stays up, and a commit reverted at verify tells a caller who reads every path why. The unit ones need no VM;
# the net ones run T-MCP-12 on a net VM (it moves eth3 into the box's namespace).
#   MUTATIONS=mcp22 VM=root@<address> perl test/lab/mutate.pl
[
 { name => "no handover: the old row's port is released after the new row brought it up", file => "internal/recon/netdev/links.go", unit => "./internal/recon/netdev",
   from => "\tif len(hs) == 0 {\n\t\treturn nil, a\n\t}\n\tat := map", to => "\tif true {\n\t\treturn nil, a\n\t}\n\tat := map",
   test => 'TestAPortsRowReplacedInOneCommitKeepsThePort' },
 { name => "the plan keeps the old record, so the port is released anyway", file => "internal/recon/netdev/links.go", unit => "./internal/recon/netdev",
   from => "\tb.Owned = handedOver(a.Owned, hs)\n", to => "\tb.Owned = a.Owned\n",
   test => 'TestAPortsRowReplacedInOneCommitKeepsThePort' },
 { name => "a port is handed to a row for another port", file => "internal/recon/netdev/links.go", unit => "./internal/recon/netdev",
   from => "\t\treturn ok && li.Name == o.Name\n", to => "\t\treturn ok && li.Name != \"\"\n",
   test => 'TestAPortsRowReplacedInOneCommitKeepsThePort' },
 { name => "no handover, on the real stack: the restore is reverted at verify", file => "internal/recon/netdev/links.go",
   from => "\tif len(hs) == 0 {\n\t\treturn nil, a\n\t}\n\tat := map", to => "\tif true {\n\t\treturn nil, a\n\t}\n\tat := map",
   test => '^TestTokenRestoreWithOtherRowIDsKeepsThePort$' },
 { name => "the handover loses the record, so the restored row's port is never released", file => "internal/recon/netdev/kernel_linux.go",
   from => "\t\t\tif _, has := st.Links[a.To]; !has {\n\t\t\t\tst.Links[a.To] = o\n\t\t\t}", to => "\t\t\t_ = o",
   test => '^TestTokenRestoreWithOtherRowIDsKeepsThePort$' },
 { name => "a reader of every path is held from a verify revert's reason", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "\tif e.readsAll(a) {\n\t\treturn\n\t}\n\ta.holdReport(rep, e.reg.HasObject)", to => "\tif false \&\& e.readsAll(a) {\n\t\treturn\n\t}\n\ta.holdReport(rep, e.reg.HasObject)",
   test => 'TestVerifyRevertCarriesItsReasonToAReaderOfEverything' },
 { name => "every actor is shown the whole report", file => "internal/commit/pipeline.go", unit => "./internal/commit",
   from => "\tif e.readsAll(a) {\n\t\treturn\n\t}\n\ta.holdReport(rep, e.reg.HasObject)", to => "\treturn\n",
   test => 'TestVerifyRevertCarriesItsReasonToAReaderOfEverything' },
 { name => "the held reason does not say where to read it", file => "internal/commit/history.go", unit => "./internal/commit",
   from => "const heldWhere = \": a user or token that may read every path is shown it here, and it is in the revision's history and the audit log\"",
   to => "const heldWhere = \"\"",
   test => 'TestVerifyRevertCarriesItsReasonToAReaderOfEverything' },
]
