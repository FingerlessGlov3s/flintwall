package nettest

// certElsewhere names, for each setting of /system/certificate and NTS, the test that reads it back
// from what OpenSSL, Pebble, named or chrony saw, or why none does.
func certElsewhere() map[string]string {
	out := map[string]string{}
	add := func(path, test string, fields ...string) {
		for _, f := range fields {
			out[path+" "+f] = "read back in " + test
		}
	}
	const c, ca, m, a, d = "/system/certificate", "/system/certificate/authority", "/system/certificate/management", "/system/certificate/acme-account", "/system/certificate/dns-update"
	add(c, "TestBoxCAAndManagementCertificate, by openssl verify and openssl x509 -text", "name", "subject-alt-name", "key-type", "key-size", "days-valid")
	add(c, "TestImportedCertificates, by openssl x509 and pkey against the files imported", "certificate", "private-key", "trusted", "expiry-warning")
	add(c, "TestACMEHTTP01OnBothFamilies, by Pebble issuing and openssl verify", "source", "acme-account", "acme-challenge", "acme-http-zones")
	add(c, "TestACMEDNS01ByDynamicUpdate, by named holding the record and Pebble issuing", "acme-dns-update")
	add(c, "TestACMERenewalRevocationAndLimits, by the certificate's dates and Pebble's renewal information", "acme-profile", "acme-renewal-info")
	out[c+" common-name"] = "in the subject of every certificate made here: TestCertSubjectAndUsage in internal/recon/certificate reads it with Go's parser, and TestImportedCertificates' request with openssl req"
	for _, f := range []string{"organization", "unit", "locality", "state", "country"} {
		out[c+" "+f] = "written to the subject, as common-name: TestCertSubjectAndUsage in internal/recon/certificate"
	}
	out[c+" key-usage"] = "TestCertSubjectAndUsage in internal/recon/certificate reads KeyUsage and ExtKeyUsage, and openssl verify -purpose sslserver in TestBoxCAAndManagementCertificate needs tls-server"
	out[c+" renew-before"] = "TestCAAndManagementCertificate in internal/recon/certificate renews at two thirds, and TestACMERenewalRevocationAndLimits reads next-renewal against the certificate's own dates"
	out[c+" acme-preferred-chain"] = "not read back: Pebble offers alternate chains only with PEBBLE_ALTERNATE_ROOTS, which the suite doesn't set yet. The chain picked is endsAt's, unit-tested"
	out[c+" acme-reuse-key"] = "not read back by a lab test: the key's reference is kept across an order, by orderOnce. Left for the ACME follow-up"
	out[c+" comment"] = "a note in config, which nothing outside it holds"
	out[c+" disabled"] = "TestLocalRows in internal/recon/certificate: a disabled row leaves the dynamic layer and the store"
	add(ca, "TestBoxCAAndManagementCertificate, by openssl x509 -ext nameConstraints", "name-constraints", "permitted-names")
	out[ca+" common-name"] = "the CA's subject: TestCertSubjectAndUsage in internal/recon/certificate"
	out[ca+" key-type"] = "the CA's key: TestCertSubjectAndUsage in internal/recon/certificate"
	out[ca+" key-size"] = "the CA's key: TestCertSubjectAndUsage in internal/recon/certificate"
	out[ca+" days-valid"] = "the CA's NotAfter: TestCertSubjectAndUsage in internal/recon/certificate"
	add(m, "TestBoxCAAndManagementCertificate, by openssl verify for each name and address", "include-host-name", "include-addresses")
	for _, f := range []string{"extra-names", "key-type", "key-size", "days-valid", "renew-before"} {
		out[m+" "+f] = "TestCertSubjectAndUsage and TestCAAndManagementCertificate in internal/recon/certificate, on the certificate made"
	}
	add(a, "TestACMEHTTP01OnBothFamilies, by Pebble registering it", "name", "directory-url", "terms-agreed", "trusted-certs", "contact")
	add(a, "TestACMERenewalRevocationAndLimits, by Pebble refusing an account without them and taking one with", "eab-key-id", "eab-hmac-key")
	out[a+" key-algorithm"] = "not read back: Pebble shows no account's key. The rollover is x/crypto's"
	out[a+" comment"] = "a note in config, which nothing outside it holds"
	out[a+" disabled"] = "leaves the account out of the desired state, as any row: an order with it fails, which TestACMERenewalRevocationAndLimits' failed orders read the same way"
	add(d, "TestACMEDNS01ByDynamicUpdate, by named taking the update, and refusing the wrong key", "name", "server", "port", "zone", "tsig-key-name", "tsig-algorithm", "tsig-secret", "propagation-delay", "check-visible")
	out[d+" transport"] = "not read back: udp, the default, is what TestACMEDNS01ByDynamicUpdate captures; tcp is the same message"
	out[d+" ttl"] = "not read back: the record's TTL at named. Left for the ACME follow-up"
	out[d+" comment"] = "a note in config, which nothing outside it holds"
	out[d+" disabled"] = "leaves the server out of the desired state, as any row"
	add("/system/ntp/client", "TestNTSClientTrustsItsRows, by chronyc authdata", "trusted-certs", "nosystemcert")
	out["/system/ntp/client nts-refresh"] = "TestChronyNTSConfig in internal/recon/chrony, and chronyd -p in TestNTPClientSettings reads the file"
	add("/system/ntp/client/server", "TestNTSClientTrustsItsRows, by chronyc authdata and the sources file", "trusted-certs")
	out["/system/ntp/client/server ntsport"] = "TestChronyNTSConfig in internal/recon/chrony: the source line chronyd reads"
	add("/system/ntp/server", "TestNTSServerOnTheBox, by a chronyd client's authdata", "nts-server", "nts-certificate")
	for _, f := range []string{"nts-port", "nts-processes", "max-nts-connections", "nts-rotate", "nts-ratelimit-interval", "nts-ratelimit-burst", "nts-server-name"} {
		out["/system/ntp/server "+f] = "TestChronyNTSConfig in internal/recon/chrony, written to the config chronyd -p reads; nts-port's default is what TestNTSServerOnTheBox's client reaches"
	}
	return out
}
