//go:build linux

package nettest

import (
	"fmt"
	"os"
	"testing"
)

// TestDNSOverTLSWithATrustedRow: T-CERT-3 for DNS over TLS, on both families. An upstream whose
// certificate a private CA signed gets no answer through with the system bundle alone, the
// control, and answers once that CA is a trusted row in /ip/dns trusted-certs, written beside the
// system bundle into the file unbound reads.
func TestDNSOverTLSWithATrustedRow(t *testing.T) {
	l := newDNSLab(t, false)
	dir := tmpdir(t)
	ca, caKey := testCA(t, dir, "DoT Test CA")
	crt, key := testLeaf(t, dir, "dot", ca, caKey, "DNS:dns.example.net", 30)
	os.Chmod(key, 0o644)
	l.startUpstream(t, fmt.Sprintf("tls-service-key: %q\n\ttls-service-pem: %q\n\ttls-port: 853\n\tinterface: %s@853\n\tinterface: %s@853", key, crt, l.up.addr4, l.up.addr6), "")
	x := l.b.Begin()
	caRow := x.Add("/system/certificate", obj{"name": "dotca", "source": "imported", "certificate": read(t, ca), "trusted": true})
	x.apply()
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			x := l.b.Begin()
			x.Set("/ip/dns", "", l.base(l.up.addr(f)+"#dns.example.net", obj{"use-tls": true, "trusted-certs": []string{}}))
			l.allowLAN(x)
			x.apply()
			l.control(t, "flush_zone", ".")
			if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); got.has("192.0.2.80") {
				t.Fatalf("answered with the private CA not trusted: %v", got.records)
			}
			x = l.b.Begin()
			x.Set("/ip/dns", "", obj{"trusted-certs": []string{caRow}})
			x.apply()
			l.control(t, "flush_zone", ".")
			if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !got.has("192.0.2.80") {
				t.Errorf("no answer with the CA trusted: %s %v", got.status, got.records)
			}
		})
	}
}
