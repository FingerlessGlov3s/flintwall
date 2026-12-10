# Break checks for the clean-up (cleanup-1121). Run with MUTATIONS=cleanup1121 perl test/lab/mutate.pl
# The first four run as unit tests; the last has no unit and runs on a net VM (the L2TP count).
[
 { name => "a staged notes file is read whatever its size", file => "internal/update/fetch/notes.go", unit => "./internal/update/fetch",
   from => 'if fi.Size() > index.MaxNotes {', to => 'if false {',
   test => 'TestStagedNotesAreBounded' },
 { name => "a staged index ignores the notes beside it", file => "internal/update/fetch/fetched.go", unit => "./internal/update/fetch",
   from => 'notes, nerrs := readStagedNotes(filepath.Dir(path), data)', to => 'var notes map[string][]byte; var nerrs map[string]string',
   test => 'TestStagedIndexTakesStagedNotes' },
 { name => "an audit export is not on the record", file => "internal/commit/auditlog.go", unit => "./internal/commit",
   from => 'e.auditExport(a, text, n, err)', to => '_, _ = text, n',
   test => 'TestAuditExportIsAudited' },
 { name => "the image's accounts are not all reserved", file => "internal/schema/system/user.go", unit => "./test/repo",
   from => '"flintcap", "flintconn", "flintweb", "flintwall-update", "flintwall-notify", "radvd", "dhcpcd",', to => '',
   test => 'TestEveryImageAccountNameIsReserved' },
 { name => "the L2TP status leaves out the dropped control frames", file => "internal/recon/l2tp/l2tp.go",
   from => 'out["control-rx-dropped"] = r.RxDropped()', to => 'out["control-rx-dropped"] = r.RxDropped() * 0',
   test => 'TestL2TPControlFramesDroppedAreCounted' },
]
