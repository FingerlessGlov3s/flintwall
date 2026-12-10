# Break checks for the container setting read-back work (A-2520). Run with MUTATIONS=debtct perl
# test/lab/mutate.pl. The last one is a unit test; the others run the network tests on a container box
# (the HA-capable net VM), each aimed at the case that reads the field back.
my $ctr = "cmd/flintwall-ctr/main_linux.go";
my $act = "internal/recon/container/actions.go";
my $val = "internal/schema/container/validate.go";
[
 { name => "image verify accepts an unverifiable image", file => $ctr,
   from => "		v, err := d.resolve(ra, ref)\n		if err != nil {\n			return nil, err\n		}\n		if rec, ok := v.(pull.Record)", to => "		v, err := d.resolve(ra, ref)\n		_ = err\n		if rec, ok := v.(pull.Record)",
   test => 'TestEveryContainerImagesAndRegistries' },
 { name => "component-keep is read from no row", file => "internal/recon/container/component.go",
   from => "} else if r, ok := settingsFrom(env); ok {", to => "} else if r, ok := settingsFrom(env); ok && false {",
   test => 'TestEveryContainerComponentKeep' },
 { name => "a pull outside repository-prefix is made", file => $act,
   from => "func prefixCheck(cfg *schema.Config, ref ct.Ref) error {", to => "func prefixCheck(cfg *schema.Config, ref ct.Ref) error {\n	if true {\n		return nil\n	}",
   test => 'TestEveryContainerImagesAndRegistries' },
 { name => "a container pins a disabled image row", file => $val,
   from => 'r.Get("digest").Str() == digest && !r.Get("disabled").Bool()', to => 'r.Get("digest").Str() == digest',
   test => 'TestEveryContainerImagesAndRegistries' },
 { name => "a container attaches to a disabled network", file => $val,
   from => 'ok && nr.Get("disabled").Bool() {', to => 'ok && false && nr.Get("disabled").Bool() {',
   test => 'TestEveryContainerNetworks' },
 { name => "a refused auto update waits for the interval", file => "internal/recon/container/updates.go", unit => "./internal/recon/container",
   from => "			s.up.next[r.ID] = now.Add(time.Minute)\n			continue", to => "			continue",
   test => 'TestAutoRetriesARefusedCommitNextTick' },
]
