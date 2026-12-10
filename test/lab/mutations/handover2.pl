# Break checks for A-5713 (MCP-25): a made interface's or a WireGuard tunnel's row replaced in one commit by a
# row of the same kind and name hands its record over, and nothing is removed. The unit ones need no VM; the
# net ones run T-HO-2 on a net VM.
#   MUTATIONS=handover2 VM=root@<address> perl test/lab/mutate.pl
[
 { name => "no handover for a made interface: the old VLAN's removal deletes what the new row found", file => "internal/recon/netdev/links.go", unit => "./internal/recon/netdev",
   from => "\t\t} else if l.Path != o.Path {\n\t\t\treturn false\n\t\t}", to => "\t\t} else {\n\t\t\treturn false\n\t\t}",
   test => 'TestAVLANsRowReplacedInOneCommitKeepsTheVLAN' },
 { name => "a row of another kind takes a made interface's record", file => "internal/recon/netdev/links.go", unit => "./internal/recon/netdev",
   from => "\t\t} else if l.Path != o.Path {\n\t\t\treturn false\n\t\t}", to => "\t\t} else if false {\n\t\t\treturn false\n\t\t}",
   test => 'TestAVLANsRowReplacedInOneCommitKeepsTheVLAN' },
 { name => "a veth's other end does not follow its pair", file => "internal/recon/netdev/links.go", unit => "./internal/recon/netdev",
   from => "\t\t\t\t\ths = append(hs, handover{From: peerID(h.From), To: peerID(h.To), At: j})\n", to => "\t\t\t\t\t_ = j\n",
   test => 'TestAVethRowReplacedInOneCommitKeepsThePair' },
 { name => "no handover for WireGuard: the old row's record removes the tunnel", file => "internal/recon/netdev/wg.go", unit => "./internal/recon/netdev",
   from => "\tif len(hs) == 0 {\n\t\treturn nil, a\n\t}\n\tvar ops", to => "\tif true {\n\t\treturn nil, a\n\t}\n\tvar ops",
   test => 'TestAWireGuardRowReplacedInOneCommitKeepsTheTunnel' },
 { name => "a tunnel of another name takes WireGuard's record", file => "internal/recon/netdev/wg.go", unit => "./internal/recon/netdev",
   from => "\t\treturn there && ap.Name == t.Name\n", to => "\t\treturn there || ap.Name != \"\"\n",
   test => 'TestAWireGuardRowReplacedInOneCommitKeepsTheTunnel' },
 { name => "WireGuard's plan keeps the old record, so the tunnel is removed anyway", file => "internal/recon/netdev/wg.go", unit => "./internal/recon/netdev",
   from => "\tb.Applied = handedOver(a.Applied, hs)\n", to => "\tb.Applied = a.Applied\n",
   test => 'TestAWireGuardRowReplacedInOneCommitKeepsTheTunnel' },
 { name => "no handover for a made interface, on the real stack: the restore is reverted", file => "internal/recon/netdev/links.go",
   from => "\t\t} else if l.Path != o.Path {\n\t\t\treturn false\n\t\t}", to => "\t\t} else {\n\t\t\treturn false\n\t\t}",
   test => '^TestRestoreWithOtherRowIDsKeepsVLANAndWireGuard$' },
 { name => "no handover for WireGuard, on the real stack: the restore is reverted", file => "internal/recon/netdev/wg.go",
   from => "\tif len(hs) == 0 {\n\t\treturn nil, a\n\t}\n\tvar ops", to => "\tif true {\n\t\treturn nil, a\n\t}\n\tvar ops",
   test => '^TestRestoreWithOtherRowIDsKeepsVLANAndWireGuard$' },
 { name => "the VLAN's handover loses the record, so its row's removal leaves the VLAN", file => "internal/recon/netdev/kernel_linux.go",
   from => "\t\t\tif _, has := st.Links[a.To]; !has {\n\t\t\t\tst.Links[a.To] = o\n\t\t\t}", to => "\t\t\t_ = o",
   test => '^TestRestoreWithOtherRowIDsKeepsVLANAndWireGuard$' },
]
