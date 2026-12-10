# Break checks for the two fixes after the full sharded run on 2250b93: a feature write the
# driver takes and doesn't do (e1000e's tx-vlan), the tin field's listing, and the carrier
# check still seeing a reset once each case starts from a settled port.
# Run with MUTATIONS=netfail VM=... perl test/lab/mutate.pl
[
 { name => "a feature the driver keeps is left for Verify to find", file => "internal/recon/netdev/ethtool_linux.go",
   from => 'kept := featuresKept(want, after.Features)', to => 'kept := featuresKept(nil, after.Features)',
   test => '^TestEthernetDriverSettings$/^eth3$' },
 { name => "a kept feature isn't seen", file => "internal/recon/netdev/links.go", unit => "./internal/recon/netdev",
   from => 'asked && there && g != v {', to => 'asked && there && g != v && false {',
   test => 'TestFeaturesKept' },
 { name => "the tin field's mask leaves bit 23", file => "internal/compile/nft/nat_mangle.go",
   from => 'const tinMask = 0x00f00000', to => 'const tinMask = 0x00700000',
   test => 'TestEveryFirewallSetting/_firewall_mangle_new-tin$' },
 { name => "rx-checksum, which resets e1000, is declared live", file => "internal/schema/iface/iface.go",
   from => 'f("rx-checksum", onOffDrv, "driver", flap, "Offload", "Let the NIC verify received checksums. driver leaves the driver\'s choice."),',
   to   => 'f("rx-checksum", onOffDrv, "driver", live, "Offload", "Let the NIC verify received checksums. driver leaves the driver\'s choice."),',
   test => 'TestEverySetting/ethernet$' },
]
