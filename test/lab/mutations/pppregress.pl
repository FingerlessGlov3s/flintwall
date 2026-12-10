# The engine holds an HA active-only row the runtime has not written a hold for, while the box is not
# the active one (A-2170), checked by the unit tests that read the effective view and the role.
# MUTATIONS=pppregress runs these alone. The lab side is T-HA-5 (TestHAStandbyIsSilent), which captures
# from before the active-only list reaches the standby.
[
 { name => "the engine never asks whether the box holds its active-only rows", file => "internal/commit/managed.go", unit => "./internal/commit",
   from => 'asked, held = true, e.opts.ActiveOnlyHeld()', to => 'asked, held = true, false',
   test => 'TestAnActiveOnlyRowIsHeldBeforeTheRuntimeWrites' },
 { name => "the active box holds its active-only rows too", file => "internal/commit/managed.go", unit => "./internal/commit",
   from => "\t\tif !held {\n\t\t\treturn l\n\t\t}\n", to => "\t\t_ = held\n",
   test => 'TestAnActiveOnlyRowIsHeldBeforeTheRuntimeWrites' },
 { name => "the fill-in is not the HA owner's", file => "internal/commit/managed.go", unit => "./internal/commit",
   from => '		l.Fields[key]["disabled"] = schema.LayerValue{Value: heldValue, Owner: schemaha.ActiveOnlyOwner}', to => '		l.Fields[key]["disabled"] = schema.LayerValue{Value: heldValue, Owner: "engine"}',
   test => 'TestAnActiveOnlyRowIsHeldBeforeTheRuntimeWrites' },
 { name => "the HA runtime always says hold", file => "internal/recon/ha/runtime.go", unit => "./internal/recon/ha",
   from => "\treturn r != \"active\"\n}", to => "\treturn true\n}",
   test => 'TestHoldsActiveOnlyFollowsTheRole' },
 { name => "the HA runtime never says hold", file => "internal/recon/ha/runtime.go", unit => "./internal/recon/ha",
   from => "\treturn r != \"active\"\n}", to => "\treturn false\n}",
   test => 'TestHoldsActiveOnlyFollowsTheRole' },
];
