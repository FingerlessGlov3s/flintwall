# Break checks for the installer and journal fixes (A-4190, A-4191): the installer's output on a machine with no serial port, and a candidate of a format-2 journal whose change is in
# an edit record, read across a schema move. Run with MUTATIONS=r8confirmos perl test/lab/mutate.pl. Unit tests, no VM.
[
 { name => "a format 2 journal's words are read from its start alone, not from its edits too", file => "internal/commit/candjournal.go", unit => "./internal/commit",
   from => "all := append(append([]changeFile{}, rec.Changes...), editRowsAfter(rest)...)", to => "all := append([]changeFile{}, rec.Changes...)",
   test => 'TestCandidateCrossesASchemaMove' },
 { name => "the edit rows after the start are not collected", file => "internal/commit/candjournal.go", unit => "./internal/commit",
   from => "if !whole || err != nil || rec.Kind != kindEdit {", to => "if !whole || err != nil || rec.Kind == kindEdit {",
   test => 'TestCandidateCrossesASchemaMove' },
 { name => "the installer's output stays on the serial port on a machine with none", file => "image/installer/overlay/usr/libexec/flintwall/installer-init", unit => "./test/repo",
   from => "exec >/dev/tty1 2>&1", to => "true",
   test => 'TestInstallerOutputGoesToTheDisplayWhenTheMachineHasNoSerialPort' },
];
