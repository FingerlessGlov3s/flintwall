# Break checks for the actions fixes (A-3472 to A-3527): the declaration the engine reads, the
# audit mark, argument refusals that name their field, the paging cursor, the download ticket's owner, the
# download's streaming and a job's owner. All run as unit tests, so no VM is needed:
#   MUTATIONS=m8actions perl test/lab/mutate.pl
[
 { name => "an action's permission is read whatever it declares", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => "need := Perm(decl.NeedsOf())\n", to => "need := PermRead\n",
   test => 'TestActionNeedsAsDeclared' },
 { name => "every action is audited, read-only or not", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => "if !decl.ReadOnly || decl.Audited {", to => "if true {",
   test => 'TestReadOnlyActionsAreNotAudited' },
 { name => "a missing argument's field is left out", file => "internal/commit/reconcile.go", unit => "./internal/commit",
   from => "\"required\", path, decl.Args[i].Name, \"must be set\")", to => "\"required\", path, \"\", \"must be set\")",
   test => 'TestActionArgumentRefusalsNameTheField' },
 { name => "the paging cursor ignores the sort value", file => "internal/paging/paging.go", unit => "./internal/paging",
   from => "d := Compare(sortValue(row, q, key), c.Key[0])", to => "d := 0",
   test => 'TestPageReadsEveryRowOnce' },
 { name => "a download is fetched by anyone", file => "internal/commit/downloads.go", unit => "./internal/api",
   from => "t.owner != downloadOwner(a) ||", to => "",
   test => 'TestDownloadRoute' },
 { name => "a backup is read into memory to hash it", file => "internal/recon/backup/backup.go", unit => "./internal/recon/backup",
   from => "if _, err := io.Copy(h, fh); err != nil {", to => "if _, err := func() (int64, error) { b, err := io.ReadAll(fh); h.Write(b); return 0, err }(); err != nil {",
   test => 'TestBigBackupRoundTrip' },
 { name => "another user sees a job", file => "internal/commit/jobs.go", unit => "./internal/commit",
   from => "return a.User == j.User && a.CanRead(j.Path) ||", to => "return true ||",
   test => 'TestJobVisibility' },
 { name => "a job that can't be cancelled is cancelled", file => "internal/commit/jobs.go", unit => "./internal/commit",
   from => "if !can {", to => "if !can && running && false {",
   test => 'TestJobCancel' },
 { name => "a body over the cap is a plain 400", file => "internal/api/errors.go", unit => "./internal/api",
   from => "return http.StatusRequestEntityTooLarge", to => "return http.StatusBadRequest",
   test => 'TestBodyTooBig' },
]
