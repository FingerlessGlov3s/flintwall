# Break checks for bind-to-device's enforcement (A-780): the seccomp filter's socket options that
# pick an interface, the grants that let them through, and the probe that reads them.
# Run with MUTATIONS=bindenforce VM=... perl test/lab/mutate.pl
my $s = "internal/addon/sandbox";
my $p = "test/addon/bindprobe/main.go";
my @opts = (
 ["SO_BINDTODEVICE", '{Name: "SO_BINDTODEVICE", Level: solSock, Opt: 25},'],
 ["SO_BINDTOIFINDEX", '{Name: "SO_BINDTOIFINDEX", Level: solSock, Opt: 62},'],
 ["IP_UNICAST_IF", '{Name: "IP_UNICAST_IF", Level: solIP, Opt: 50},'],
 ["IP_MULTICAST_IF", '{Name: "IP_MULTICAST_IF", Level: solIP, Opt: 32, MulticastIf: true},'],
 ["IPV6_MULTICAST_IF", '{Name: "IPV6_MULTICAST_IF", Level: solIPv6, Opt: 17, MulticastIf: true},'],
 ["IPV6_UNICAST_IF", '{Name: "IPV6_UNICAST_IF", Level: solIPv6, Opt: 76},'],
 ["IPV6_PKTINFO", '{Name: "IPV6_PKTINFO", Level: solIPv6, Opt: 50},'],
);
[
 # The filter, against its VM run of each option with its own list and controls.
 { name => "setsockopt is let through whole", file => "$s/seccomp.go", unit => "./$s",
   from => '54: sockoptIface,', to => '54: anyArgs,',
   test => 'TestSeccompInterfaceOptions' },
 { name => "setsockopt is let through whole, on a box", file => "$s/seccomp.go",
   from => '54: sockoptIface,', to => '54: anyArgs,',
   test => '^TestAddonBindToDevice$' },
 { name => "an option is refused at every level", file => "$s/seccomp.go", unit => "./$s",
   from => 'bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: l, SkipTrue: uint8(len(opts) + 2)}', to => 'bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: l, SkipTrue: 0}',
   test => 'TestSeccompInterfaceOptions' },
 { name => "the level's high bits are read", file => "$s/seccomp.go", unit => "./$s",
   from => 'b := []bpf.Instruction{bpf.LoadAbsolute{Off: offArg0 + 8, Size: 4}}', to => 'b := []bpf.Instruction{bpf.LoadAbsolute{Off: offArg0 + 12, Size: 4}}',
   test => 'TestSeccompInterfaceOptions' },
 { name => "the option name's high bits are read", file => "$s/seccomp.go", unit => "./$s",
   from => 'b = append(b, bpf.LoadAbsolute{Off: offArg0 + 16, Size: 4})', to => 'b = append(b, bpf.LoadAbsolute{Off: offArg0 + 20, Size: 4})',
   test => 'TestSeccompInterfaceOptions' },
 { name => "a multicast listen grants every option", file => "$s/seccomp.go", unit => "./$s",
   from => 'if s.BindToDevice || o.MulticastIf && s.MulticastIf {', to => 'if s.BindToDevice || s.MulticastIf {',
   test => 'TestSeccompInterfaceOptions' },
 { name => "a multicast listen grants every option, on a box", file => "$s/seccomp.go",
   from => 'if s.BindToDevice || o.MulticastIf && s.MulticastIf {', to => 'if s.BindToDevice || s.MulticastIf {',
   test => '^TestAddonBindToDevice$' },
 # Each option let through on its own, on a box, where the probe sets it as an addon.
 (map { { name => "$_->[0] is let through, on a box", file => "$s/seccomp.go",
   from => $_->[1], to => '',
   test => '^TestAddonBindToDevice$' } } @opts),
 # The grants, from the manifest to the filter fw-addon-run loads.
 { name => "bind-to-device never reaches the sandbox", file => "internal/addon/run/netinput.go", unit => "./internal/addon/run",
   from => 'in.Sockopts.BindToDevice = n.BindToDevice', to => '_ = n.BindToDevice',
   test => 'TestNetInputFromManifests' },
 { name => "bind-to-device never reaches the sandbox, on a box", file => "internal/addon/run/netinput.go",
   from => 'in.Sockopts.BindToDevice = n.BindToDevice', to => '_ = n.BindToDevice',
   test => '^TestAddonBindToDeviceBoundICMP$' },
 { name => "a multicast listen grants nothing", file => "internal/addon/run/netinput.go", unit => "./internal/addon/run",
   from => "\t\tif l.Multicast != \"\" {\n", to => "\t\tif false {\n",
   test => 'TestNetInputFromManifests' },
 { name => "the spec loses the grants", file => "$s/spec.go", unit => "./internal/addon/run",
   from => "\t\tSockopts: in.Sockopts,\n", to => "",
   test => 'TestNetInputFromManifests' },
 { name => "fw-addon-run grants everything", file => "$s/run_linux.go",
   from => 'return seccomp(s.Sockopts)', to => 'return seccomp(Sockopts{BindToDevice: true})',
   test => '^TestAddonBindToDevice$' },
 { name => "fw-addon-run grants nothing", file => "$s/run_linux.go",
   from => 'return seccomp(s.Sockopts)', to => 'return seccomp(Sockopts{})',
   test => '^TestAddonBindToDeviceBoundICMP$' },
 # The probe's own: what makes its answers worth reading.
 { name => "the probe sets no option", file => $p,
   from => "\t\tr.Errno = errnoName(set(fd))\n", to => "\t\t_ = set\n",
   test => '^TestAddonBindToDevice$' },
 { name => "the probe's IPv6 checks use IPv4", file => $p,
   from => "\tif strings.HasSuffix(check, \"-6\") {\n\t\treturn v6", to => "\tif false {\n\t\treturn v6",
   test => '^TestAddonBindToDevice$' },
]
