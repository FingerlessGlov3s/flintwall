# Break checks for the physical box's tests (A-2540): each breaks the product one way where a bare-metal test
# should notice, so the tests are shown able to fail on the real hardware too. They run on the box, with the
# far end set up (test/lab/baremetal/README.md): FW_BM_NIC, FW_BM_PEER_* and the variables of baremetal-env.sh
# in the environment, VM, SSH, SCP and DIR from baremetal-env.sh.
#   MUTATIONS=baremetalnet perl test/lab/mutate.pl
[
 { name => "a VLAN is made with the wrong id", file => "internal/recon/netdev/attrs.go",
   from => '{Field: "vlan-id", ID: iflaVlanID, Val: u16(r.Get("vlan-id").Int()), Class: attrRecreate}',
   to   => '{Field: "vlan-id", ID: iflaVlanID, Val: u16(r.Get("vlan-id").Int() + 1), Class: attrRecreate}',
   test => '^TestBMVLAN$' },
 { name => "the port's status reads link-ok with no carrier", file => "internal/recon/netdev/status_linux.go",
   from => "\tcase l.Carrier:\n\t\tout[\"status\"] = \"link-ok\"", to => "\tcase !l.Carrier:\n\t\tout[\"status\"] = \"link-ok\"",
   test => '^TestBMCarrier$' },
 { name => "a masquerade is written as a plain accept", file => "internal/compile/nft/nat_mangle.go",
   from => '		return "masquerade" + natFlags(r)', to => '		return "accept"',
   test => '^TestBMNAT$' },
]
