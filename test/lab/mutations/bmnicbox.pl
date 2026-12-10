# Break checks for rss-table=default (A-2722) that need a port with an indirection table over two or
# more rings: igb on the lab's physical box. Run there, as baremetalnet.pl is (test/lab/baremetal/README.md),
# with FW_ETH_NICS naming the box's test ports:
#   MUTATIONS=bmnicbox perl test/lab/mutate.pl
[
 { name => "status calls every table the driver's", file => "internal/recon/netdev/status_linux.go",
   from => "\t\tif e.RSSWritten {\n\t\t\tout[\"rss-table-source\"] = \"written\"", to => "\t\tif false {\n\t\t\tout[\"rss-table-source\"] = \"written\"",
   test => '^TestEthernetRSSDefault$' },
 { name => "default isn't written: the table stays the user's", file => "internal/recon/netdev/ethknobs_linux.go",
   from => 'reset := hasTable && spec == rssDefault', to => 'reset := false && spec == rssDefault',
   test => '^TestEthernetRSSDefault$' },
 { name => "a table write is not on record", file => "internal/recon/netdev/ethknobs_linux.go",
   from => "\tif table != nil && rss != nil {\n\t\tif err := rss(true)", to => "\tif false && rss != nil {\n\t\tif err := rss(true)",
   test => '^TestEthernetRSSDefault$' },
]
