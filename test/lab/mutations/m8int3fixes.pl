# Break checks for the third integration's fixes (A-4830 to A-4836): the text import's upgrade comment, the NAT
# form's ICMP types, a finished scrub's percent and the processor banner.
# Run with MUTATIONS=m8int3fixes perl test/lab/mutate.pl
# All unit: no VM.
[
 { name => "the text import quotes the upgrade comment", file => "internal/schema/migrate_v5.go", unit => "./internal/schema",
   from => 'func (r textRow) str(n string) string { return r[n] }', to => 'func (r textRow) str(n string) string { return QuoteWord(r[n], false) }',
   test => 'TestMigrateV5TextAndStaged' },
 { name => "the text import stores the comment with quotes", file => "internal/schema/migrate_v5.go", unit => "./internal/commit",
   from => 'r["disabled"] = "yes"', to => 'r["disabled"] = "yes"; defer func() { r["comment"] = QuoteWord(r["comment"], false) }()',
   test => 'TestV4TextImportDisablesWithANoticeAndAPlainComment' },
 { name => "the NAT form offers an echo reply", file => "internal/schema/firewall/firewall.go", unit => "./internal/schema/firewall",
   from => 'natICMPStarts = []string{"echo-request", "info-request"', to => 'natICMPStarts = []string{"echo-request", "echo-reply", "info-request"',
   test => 'TestNATOffersOnlyICMPThatStartsAConnection' },
 { name => "an IPv4-only ICMP type is offered on an IPv6 row", file => "internal/schema/firewall/when.go", unit => "./internal/schema/firewall",
   from => 'schema.OptionWhenIsOwn(&NAT, "icmp-type", "family", []any{"ipv4"}, "timestamp-request", "info-request", "address-mask-request")', to => '',
   test => 'TestNATOffersOnlyICMPThatStartsAConnection' },
 { name => "a finished scrub keeps its examined share", file => "internal/recon/disk/pool_actions.go", unit => "./internal/recon/disk",
   from => 'if st == "finished" {
			r["percent"]', to => 'if false {
			r["percent"]',
   test => 'TestScanRecordFinishedIsWhole' },
 { name => "the processor banner starts with a no", file => "internal/recon/platform/cpu.go", unit => "./internal/recon/platform",
   from => '"CPU frequency control is not available on this machine: it has no cpufreq', to => '"no: it has no cpufreq',
   test => 'TestCPUNoCpufreq' },
]
