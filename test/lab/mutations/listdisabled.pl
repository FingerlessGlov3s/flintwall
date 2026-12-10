# Break checks for LIST-DISABLED-1: a disabled list is an
# empty list, so a row naming it matches nothing. Loaded by test/lab/mutate.pl;
# MUTATIONS=listdisabled runs only these. The lab case (the row stops matching, both families) is
# TestEveryFilterSetting's disabled step.
my $c = "internal/bird/conf";
return [
 { name => "a prefix list row whose lists are all empty loses its condition", file => "$c/filter.go", unit => "./$c",
   from => "		if len(parts) == 0 {\n			parts = []string{\"false\"}\n		}\n		out = append(out, or(parts))\n	}\n	if v := r.Get(\"match-prefix-length\")", to => "		if len(parts) > 0 {\n			out = append(out, or(parts))\n		}\n	}\n	if v := r.Get(\"match-prefix-length\")",
   test => 'TestDisabledListsMatchNothing' },
 { name => "a disabled prefix list is written with its prefixes", file => "$c/filter.go", unit => "./$c",
   from => "		var v4, v6 []string\n		skippedOf := 0\n		if r.Enabled() {", to => "		var v4, v6 []string\n		skippedOf := 0\n		if true {",
   test => 'TestDisabledListsMatchNothing' },
 { name => "an empty prefix list is the refused stand-in range", file => "$c/filter.go", unit => "./$c",
   from => "			if len(f.v) == 0 {\n				g.emptyList(Name(\"pl\", r.ID), f.fam)\n				continue\n			}", to => "			if len(f.v) == 0 {\n				f.v = []string{\"0.0.0.0/32{33,33}\"}\n			}",
   test => 'TestDisabledListsMatchNothing' },
 { name => "a disabled community list row loses its condition", file => "$c/filter.go", unit => "./$c",
   from => "		if len(parts) == 0 {\n			parts = []string{\"false\"}\n		}\n		out = append(out, \"(\"+strings.Join(parts, \" || \")+\")\")", to => "		if len(parts) > 0 {\n			out = append(out, \"(\"+strings.Join(parts, \" || \")+\")\")\n		}",
   test => 'TestDisabledListsMatchNothing' },
 { name => "a disabled community list is written as community 0:0", file => "$c/filter.go", unit => "./$c",
   from => "			if len(k.v) == 0 {\n				g.emptyList(Name(\"cl\", r.ID), k.kind)\n				continue\n			}", to => "			if len(k.v) == 0 {\n				k.v = []string{\"(0,0)\"}\n			}",
   test => 'TestDisabledListsMatchNothing' },
 { name => "an IPv4-only list is not empty on IPv6", file => "$c/filter.go", unit => "./$c",
   from => "				if g.isEmptyList(Name(\"pl\", id), fam) {\n					continue\n				}\n", to => "",
   test => 'TestDisabledListsMatchNothing' },
];
