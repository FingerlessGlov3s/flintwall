# Break checks for a table-only check's reply rule (A-5660): the sources taken from its table's routes.
#   MUTATIONS=checkipv4 perl test/lab/mutate.pl
my $net = "internal/recon/netdev";
[
 { name => "a table-only check takes no source from its table", file => "$net/rules.go", unit => "./$net",
   from => 'if ref == "" || ref == "main" {', to => 'if true {',
   test => 'TestTableOnlyCheckHasItsReplyRule' },
 { name => "a disabled route lends its address", file => "$net/rules.go", unit => "./$net",
   from => 'if !r.Enabled() || r.Get("routing-table").Str() != ref {', to => 'if r.Get("routing-table").Str() != ref {',
   test => 'TestTableOnlyCheckHasItsReplyRule' },
 { name => "another table's route lends its address", file => "$net/rules.go", unit => "./$net",
   from => 'if !r.Enabled() || r.Get("routing-table").Str() != ref {', to => 'if !r.Enabled() {',
   test => 'TestTableOnlyCheckHasItsReplyRule' },
 { name => "a route of the other family lends its address", file => "$net/rules.go", unit => "./$net",
   from => 'err != nil || dst.Addr().Is4() != target.Is4() {', to => 'err != nil || dst.Addr().Is4() != dst.Addr().Is4() {',
   test => 'TestTableOnlyCheckHasItsReplyRule' },
 { name => "an address off the gateway's subnet is a source", file => "$net/rules.go", unit => "./$net",
   from => 'if !onGw && !slices.Contains(devs, r.Get("interface").Str()) {', to => 'if !onGw && !slices.Contains(devs, r.Get("interface").Str()) && gws == nil {',
   test => 'TestTableOnlyCheckHasItsReplyRule' },
];
