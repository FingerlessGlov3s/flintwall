package nettest

// m7Elsewhere names, for each setting of M7's services, the test that reads it back from what the
// backend really did: the relay's packets, snmpd's answers, chrony's own report, smartctl or the
// certificate itself. TestEverySetting fails on a field in neither its cases nor here.
func m7Elsewhere() map[string]string {
	out := map[string]string{}
	add := func(path, test string, fields ...string) {
		for _, f := range fields {
			out[path+" "+f] = "read back in " + test
		}
	}
	add("/ip/mdns-relay", "TestMDNSRelayOneWay, from avahi-browse and captures", "name", "from", "to", "services", "comment")
	add("/ip/mdns-relay", "TestMDNSRelaySetsStayApart, from avahi-browse on four networks", "direction")
	add("/ip/mdns-relay", "TestMDNSRelayFilters, from avahi-browse and captures", "family", "from-address", "instance-name", "rate-limit", "disabled")
	add("/system/snmp", "TestSNMPv3FromItsSource, by snmpget", "contact", "location", "listen-address")
	add("/system/snmp", "TestSNMPComesBackAndGoesAway, by snmpget and the socket table", "disabled")
	add("/system/snmp", "TestSNMPUserSettings, as the agent reports snmpEngineID", "engine-id")
	add("/system/snmp", "TestSNMPTraps, by snmptrapd", "traps")
	add("/system/snmp/user", "TestSNMPv3FromItsSource, by snmpget from each source", "name", "authentication-password", "encryption-password", "allowed-from", "view", "comment")
	add("/system/snmp/user", "TestSNMPv2cCommunity, by snmpget and snmpd's own file", "version", "community")
	add("/system/snmp/user", "TestSNMPUserSettings, by snmpget with each protocol", "security", "authentication-protocol", "encryption-protocol", "disabled")
	add("/system/snmp/trap-target", "TestSNMPTraps, by snmptrapd", "address", "port", "user", "inform", "src-address", "disabled", "comment")
	add("/system/ntp/client", "TestNTPClientSettings, by chronyd -p of the file chronyd runs", "disabled", "makestep-threshold", "makestep-limit", "rtcsync", "authselectmode", "nocerttimecheck", "minsources", "maxdistance")
	add("/system/ntp/client/server", "TestNTPClientSynchronises, by chronyc and the upstream's clients", "address", "minpoll", "maxpoll", "disabled", "comment")
	add("/system/ntp/client/server", "TestNTPClientSettings, by chronyc and the sources file chronyd reads", "pool", "iburst", "nts", "prefer", "maxsources", "noselect", "trust", "require", "xleave", "port", "version", "minstratum", "maxdelay")
	add("/system/ntp/server", "TestNTPServer, by an NTP client of the test's own", "disabled", "allowed-zones", "allowed-prefixes", "listen-address", "ratelimit-interval", "ratelimit-burst", "local-clock", "local-stratum")
	add("/system/ntp/client", "TestNTPClientOptions, by chronyd -p of the file chronyd runs", "maxchange-offset", "maxchange-start", "maxchange-ignore", "maxclockerror", "leapsecmode", "refresh", "acquisition-device", "source-address")
	add("/system/ntp/client", "TestNTPClientOptions, by a capture at the upstream on IPv4 and IPv6", "acquisition-port", "dscp")
	out["/system/ntp/client hwtimestamp"] = "not read back on the wire: a lab VM's virtual NIC cannot timestamp, so the line is read only as chronyd -p parses it in the unit test TestChronyServiceOptions, and a card that cannot is chrony's own refusal to start (unverified)"
	add("/system/ntp/client/server", "TestNTPSourceFamily, by chronyc sources and the upstream's clients on IPv4 and IPv6", "family")
	add("/system/ntp/client/server", "TestNTPSourceSymmetricKey, by chronyc authdata (the key number and its length), the key file chronyd reads, and an upstream that holds the same key", "key-id", "key-type", "key")
	add("/system/ntp/server", "TestNTPDeniedPrefixes, by an NTP client of the test's own on IPv4 and IPv6", "denied-prefixes")
	add("/system/ntp/server", "TestP7NTPAllowedNetworks, by an NTP client of the test's own on IPv4 and IPv6", "allowed-networks")
	add("/system/backup", "TestContainerBackupDatasets, by zfs receiving the stream the backup holds and reading the original data", "backup-datasets")
	add("/system/ntp/server", "TestNTPClientOptions, by chronyd -p and an NTP client of the test's own", "ratelimit-leak", "ratelimit-kod", "client-log-limit", "bind-device", "local-distance", "local-orphan")
	add("/system/snmp", "TestSNMPOptions, by snmpget, snmpbulkget and snmpwalk on IPv4 and IPv6", "engine-id-type", "engine-id-interface", "sys-object-id", "interface-fadeout", "max-getbulk-repeats", "max-getbulk-responses", "sys-descr", "extend")
	add("/system/snmp", "TestSNMPTemperature, by snmpget and snmpwalk on IPv4 and IPv6", "temperature")
	add("/system/disk/health", "TestDiskAlarms, by the stand-in smartctl's calls and the alarms", "smart", "smart-interval", "smart-short-test")
	add("/system/disk/health", "TestNVMeWarnings, a unit test of the alarms against recorded readings", "wear-warn", "temperature-warn")
	add("/system/master-key", "TestMasterKeyTPM, by tpm2_pcrread and the key's state after a changed boot state", "tpm-policy")
	add("/system/user", "TestTOTPRequiredForcesEnrolment, a unit test of the session's second factor, and TestM7TOTP in test/e2e through real sshd", "totp-required")
	out["/system/disk/health smart-long-test"] = "not read back: a long test due within a test's time. The schedule code is smart-short-test's, read in TestDiskAlarms, and platform.Next is unit-tested"
	out["/system/disk/health smart-avoid-scrub"] = "not read back: needs a long test due while a scrub runs. Left for the disk follow-up"
	add("/system/disk/smart", "TestDiskReadsTheRealDisks, against smartctl -l scterc", "disk", "comment")
	out["/system/disk/smart error-recovery-time"] = "read back in TestDiskReadsTheRealDisks against smartctl -l scterc, which says not supported on the lab's emulated SATA disk, so only that path is proved: a break check that stops it being written survives, and needs a real drive"
	add("/system/disk/smart", "TestNVMeWarnings, a unit test of a disk's own thresholds", "temperature-warn", "wear-warn")
	out["/system/disk/smart smart-short-test"] = "not read back per disk: the box-wide schedule's path, read in TestDiskAlarms"
	out["/system/disk/smart smart-long-test"] = "not read back per disk: as smart-short-test"
	out["/system/disk/smart disabled"] = "leaves the row out of the settings, by the same Desired that TestNVMeWarnings' overrides go through. Not read back on its own"
	for k, v := range certElsewhere() {
		out[k] = v
	}
	return out
}
