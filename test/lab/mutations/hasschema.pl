# Break checks for T-HA-8's schema half (E-HA-52): an older box refuses a newer tree, a newer box takes
# an older one. They need the HA lab VM (the patched conntrack library; the tests build the daemon with
# -tags schematest). Run with MUTATIONS=hasschema VM=... perl test/lab/mutate.pl
my $r = "internal/ha/replica/replica.go";
[
 { name => "an older box applies a newer tree", file => $r,
   from => 'if m.Schema > r.schemaVersion() {', to => 'if false {',
   test => 'TestHASchemaOlderBoxRefusesNewerTree' },
 { name => "a newer tree is not stamped with its schema", file => $r,
   from => 'Hash: hash, Schema: r.schemaVersion(), Shared: data', to => 'Hash: hash, Schema: 0, Shared: data',
   test => 'TestHASchemaOlderBoxRefusesNewerTree' },
 { name => "a resync from a newer primary is not refused", file => $r,
   from => 'if r.peer.Schema > r.schemaVersion() {', to => 'if false {',
   test => 'TestHASchemaOlderBoxRefusesNewerTree' },
 { name => "the heartbeat does not carry the schema", file => $r,
   from => 'Schema: r.schemaVersion(), Versions: l.Versions', to => 'Schema: 0, Versions: l.Versions',
   test => 'TestHASchemaOlderBoxRefusesNewerTree' },
 { name => "a box refuses any tree of another schema", file => $r,
   from => 'if m.Schema > r.schemaVersion() {', to => 'if m.Schema != r.schemaVersion() {',
   test => 'TestHASchemaNewerBoxTakesOlderTree' },
]
