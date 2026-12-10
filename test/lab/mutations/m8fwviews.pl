# Break checks for M8 step 3, the firewall's windows: a log read names its asker for the
# disk search's turn (A-4280), and ui-state's named searches (A-4283). Run with MUTATIONS=m8fwviews perl
# test/lab/mutate.pl. The Go ones run as unit tests, with no VM. logd's own turn (rust/logd/src/search.rs) is broken
# by hand in a container, as cargo mutations run on a lab VM off Linux; those, and the interface's own break
# checks, are run by hand.
[
 { name => "a log read names no asker", file => "internal/logd/client.go", unit => "./internal/logd",
   from => 'Request{Op: "read", Filter: &f, Asker: UserFrom(ctx)}', to => 'Request{Op: "read", Filter: &f}',
   test => 'TestAReadNamesItsAsker' },
 { name => "a log read names the box as its asker, whoever asked", file => "internal/logd/client.go", unit => "./internal/logd",
   from => 'Request{Op: "read", Filter: &f, Asker: UserFrom(ctx)}', to => 'Request{Op: "read", Filter: &f, Asker: "system"}',
   test => 'TestAReadNamesItsAsker' },
 { name => "the hand-written request encoder leaves the asker out", file => "internal/logd/request_json.go", unit => "./internal/logd",
   from => "\tif r.Asker != \"\" {\n\t\tb = append(b, `,\"asker\":`...)", to => "\tif false && r.Asker != \"\" {\n\t\tb = append(b, `,\"asker\":`...)",
   test => 'TestAReadNamesItsAsker' },
 { name => "ui-state has no named searches", file => "internal/schema/system/platform.go", unit => "./internal/commit",
   from => '{Name: "searches", Type:', to => '{Name: "searches-old", Type:',
   test => 'TestUIStateKeepsNamedSearches' },
 { name => "a named search may be any length", file => "internal/schema/system/platform.go", unit => "./internal/commit",
   from => '{Name: "searches", Type: schema.List(schema.String(4096), 128)', to => '{Name: "searches", Type: schema.List(schema.String(65536), 128)',
   test => 'TestUIStateKeepsNamedSearches' },
]
