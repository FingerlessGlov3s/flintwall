# Break checks for the LLDP receive filter: the LLDP receive filter refuses a frame that
# carried a VLAN tag.
#   MUTATIONS=r8confirm VM=root@<address> perl test/lab/mutate.pl
[
 { name => "the LLDP filter lets a frame that carried a VLAN tag through", file => "internal/recon/lldp/conn_linux.go",
   from => "{Code: 0x15, Jt: 0, Jf: 7, K: 0},", to => "{Code: 0x15, Jt: 0, Jf: 0, K: 0},",
   test => '^TestR8ConfirmLLDPInsideAnVLANTagIsNotANeighbour$' },
]
