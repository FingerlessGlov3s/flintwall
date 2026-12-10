# Break checks for M8 step 2, the generated windows: fields= on a status listing (A-4261) and a
# refusal's example of the field's own family (A-4271). Run with MUTATIONS=m8windows perl test/lab/mutate.pl. All
# run as unit tests, so no VM is needed. The interface's own code is checked by its unit tests (cd ui; npx vitest
# run), the reach test and the browser tour; their break checks are made by hand.
[
 { name => "fields= on a status listing keeps every status field", file => "internal/api/objects.go", unit => "./internal/api",
   from => "\t\t\tif want != nil {\n\t\t\t\tcut := make(map[string]any, len(want))", to => "\t\t\tif false && want != nil {\n\t\t\t\tcut := make(map[string]any, len(want))",
   test => 'TestStatusListingFields' },
 { name => "fields= on a status listing cuts the row, not its status", file => "internal/api/objects.go", unit => "./internal/api",
   from => "\t\t\twant[name] = true\n\t\t}\n\t\tpq.Fields = nil", to => "\t\t\twant[name] = true\n\t\t}\n\t\twant = nil",
   test => 'TestStatusListingFields' },
 { name => "an unknown status field in fields= is taken", file => "internal/api/objects.go", unit => "./internal/api",
   from => "\t\t\tif !slices.ContainsFunc(o.Status, func(s schema.StatusField) bool { return s.Name == name }) {", to => "\t\t\tif false && !slices.ContainsFunc(o.Status, func(s schema.StatusField) bool { return s.Name == name }) {",
   test => 'TestStatusListingFields' },
 { name => "an IPv4 field's refusal gives an IPv6 example", file => "internal/schema/types.go", unit => "./internal/schema",
   from => "\tcase \"ipv4\":\n\t\treturn v4\n", to => "\tcase \"ipv4\":\n\t\treturn v4 + \" or \" + v6\n",
   test => 'TestRefusalExamplesAreOfTheFamily' },
 { name => "an IPv6 field's refusal gives an IPv4 example", file => "internal/schema/types.go", unit => "./internal/schema",
   from => "\tcase \"ipv6\":\n\t\treturn v6\n\t}\n\treturn v4 + \" or \" + v6", to => "\tcase \"ipv6\":\n\t\treturn v4\n\t}\n\treturn v4 + \" or \" + v6",
   test => 'TestRefusalExamplesAreOfTheFamily' },
 { name => "a field of both families' refusal gives one example", file => "internal/schema/types.go", unit => "./internal/schema",
   from => "\t\treturn v6\n\t}\n\treturn v4 + \" or \" + v6\n", to => "\t\treturn v6\n\t}\n\treturn v4\n",
   test => 'TestRefusalExamplesAreOfTheFamily' },
]
