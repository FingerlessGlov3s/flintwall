# Break checks for the NIC driver settings written over ethtool netlink (A-2723) and rss-table=default
# (A-2722). The unit tests run here, or, for the Linux-only ones, on the VM; the last runs the lab test
# on a net VM (VM, SSH, SCP, DIR as for test/lab/run-net-tests.sh).
#   MUTATIONS=bmnic perl test/lab/mutate.pl
# The checks that need a port with an indirection table over two or more rings (igb on the physical
# box) are in bmnicbox.pl.
[
 { name => "rss-table=default is satisfied by a table this box wrote", file => "internal/recon/netdev/ethknobs.go", unit => "./internal/recon/netdev",
   from => 'if _, bad := e.KnobErr[k]; bad || !e.RSSWritten {', to => 'if true {',
   test => 'TestRSSDefaultDiff' },
 { name => "a port's baseline keeps the table as read, which rss-table takes as weights", file => "internal/recon/netdev/ownership.go", unit => "./internal/recon/netdev",
   from => 's.Knobs["rss-table"] = rssDefault', to => 's.Knobs["rss-table"] = s.Knobs["rss-table"]',
   test => 'TestRSSBaseline' },
 { name => "a table written in another boot still reads as written", file => "internal/recon/netdev/kernel.go", unit => "./internal/recon/netdev",
   from => 'return ok && boot != "" && b == boot', to => 'return ok && len(b) >= 0',
   test => 'TestRSSRecord' },
 { name => "default sends no empty table, so the kernel keeps the written one", file => "internal/recon/netdev/ethtool_nl_linux.go", unit => "./internal/recon/netdev",
   from => "\t\tcase reset:\n\t\t\tae.Bytes(ethnlARSSIndir, []byte{})", to => "\t\tcase false:\n\t\t\tae.Bytes(ethnlARSSIndir, []byte{})",
   test => 'TestRSSRequest' },
 { name => "the kernel's reason is dropped from a netlink refusal", file => "internal/recon/netdev/ethtool_nl_linux.go", unit => "./internal/recon/netdev",
   from => 'return &nlError{Errno: en, Msg: oe.Message}', to => 'return &nlError{Errno: en}',
   test => 'TestKernelRefusalKeepsTheReason|TestNetlinkSetCarriesTheKernelsReason' },
 { name => "netlink is asked for no extended acknowledgements", file => "internal/recon/netdev/ethtool_nl_linux.go", unit => "./internal/recon/netdev",
   from => 'if err := c.SetOption(netlink.ExtendedAcknowledge, true); err != nil {', to => 'if err := c.SetOption(netlink.ExtendedAcknowledge, false); err != nil {',
   test => 'TestNetlinkSetCarriesTheKernelsReason' },
 { name => "a feature write asks for nothing", file => "internal/recon/netdev/ethtool_linux.go", unit => "./internal/recon/netdev",
   from => "\t\t\tmask[i/32] |= bit\n", to => "\n",
   test => 'TestFeaturesRequest' },
 { name => "a refused channel count reaches the user without the kernel's reason", file => "internal/recon/netdev/ethknobs_linux.go",
   from => "\tvar ne *nlError\n\tif errors.As(err, &ne) {\n\t\treturn ne.Error()\n\t}", to => "\tvar ne *nlError\n\tif errors.As(err, &ne) {\n\t\treturn ne.Errno.Error()\n\t}",
   also => ['return fmt.Errorf("setting channels: %w", err)
		}
	}
	if any("rx-channels"', 'return fmt.Errorf("setting channels: %s", errText(err))
		}
	}
	if any("rx-channels"'],
   test => '^TestEthernetDriverSettings$/^eth1$' },
]
