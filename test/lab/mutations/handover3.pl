# Break checks for T-HO-3 (A-5713): the handover of a bond, a bridge and each tunnel kind on a real kernel. No
# new product code: these show the net tests fail when the handover is taken away.
#   MUTATIONS=handover3 VM=root@<address> perl test/lab/mutate.pl
[
 { name => "no handover for a made interface: the bond, bridge and tunnels are removed and made again", file => "internal/recon/netdev/links.go",
   from => "\t\t} else if l.Path != o.Path {\n\t\t\treturn false\n\t\t}", to => "\t\t} else {\n\t\t\treturn false\n\t\t}",
   test => '^TestHandover(Bond|Bridge|Tunnels)$' },
 { name => "the handover loses the record, so the row's removal later leaves the interface", file => "internal/recon/netdev/kernel_linux.go",
   from => "\t\t\tif _, has := st.Links[a.To]; !has {\n\t\t\t\tst.Links[a.To] = o\n\t\t\t}", to => "\t\t\t_ = o",
   test => '^TestHandover(Bond|Bridge|Tunnels)$' },
]
