package certificate

import (
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// Every setting that shapes a certificate made here, read from the certificate with Go's parser:
// the subject's parts, key usage for each key type, the CA's own settings, and the management
// certificate's extra names, key, lifetime and renewal.
func TestCertSubjectAndUsage(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	sec := memSecrets{}
	s := newSub(t, sec, &now)
	const ec, rs = "01J0000000000000000000SUBE", "01J0000000000000000000SUBR"
	rows := append(box("192.0.2.1/24"),
		row{path: system.CertPath, id: ec, fields: map[string]any{"name": "e", "common-name": "cn.example.org", "subject-alt-name": []string{"e.example.org"},
			"organization": "Example Org", "unit": "Ops", "locality": "Here", "state": "There", "country": "GB",
			"key-usage": []string{"digital-signature", "key-agreement", "key-encipherment", "tls-client"}}},
		row{path: system.CertPath, id: rs, fields: map[string]any{"name": "r", "subject-alt-name": []string{"r.example.org"}, "key-type": "rsa", "key-size": "3072",
			"key-usage": []string{"digital-signature", "key-encipherment", "tls-server"}}},
		row{path: system.CAPath, fields: map[string]any{"common-name": "Test Box CA", "key-type": "ec", "key-size": "secp384r1", "days-valid": 400, "name-constraints": false}},
		row{path: system.MgmtCertPath, fields: map[string]any{"extra-names": []string{"fw.example.org"}, "key-type": "rsa", "key-size": "2048", "days-valid": 30, "renew-before": "10d"}})
	c := config(t, sec, rows...)
	apply(t, s, c)
	e := layerCert(t, s, c, system.CertPath, ec)[0]
	sub := e.Subject
	if sub.CommonName != "cn.example.org" || sub.Organization[0] != "Example Org" || sub.OrganizationalUnit[0] != "Ops" || sub.Locality[0] != "Here" ||
		sub.Province[0] != "There" || sub.Country[0] != "GB" {
		t.Errorf("subject %v", sub)
	}
	if e.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyAgreement || !slices.Equal(e.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("an EC key's usage: %v %v, with key-encipherment left off", e.KeyUsage, e.ExtKeyUsage)
	}
	r := layerCert(t, s, c, system.CertPath, rs)
	if r[0].KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment || certs.SpecOf(r[0].PublicKey).String() != "rsa 3072" || r[0].Subject.CommonName != "r.example.org" {
		t.Errorf("the RSA row: %v %v %v", r[0].KeyUsage, certs.SpecOf(r[0].PublicKey), r[0].Subject)
	}
	caCert := r[1]
	if caCert.Subject.CommonName != "Test Box CA" || certs.SpecOf(caCert.PublicKey).String() != "ec secp384r1" ||
		caCert.NotAfter.Sub(caCert.NotBefore) != 400*24*time.Hour+5*time.Minute || len(caCert.PermittedDNSDomains) != 0 {
		t.Errorf("the CA: %v %v %v %v", caCert.Subject, certs.SpecOf(caCert.PublicKey), caCert.NotAfter.Sub(caCert.NotBefore), caCert.PermittedDNSDomains)
	}
	mg := layerCert(t, s, c, system.MgmtCertPath, schema.SingletonID)[0]
	if !slices.Contains(mg.DNSNames, "fw.example.org") || certs.SpecOf(mg.PublicKey).String() != "rsa 2048" || mg.NotAfter.Sub(mg.NotBefore) != 30*24*time.Hour+5*time.Minute {
		t.Errorf("the management certificate: %v %v %v", mg.DNSNames, certs.SpecOf(mg.PublicKey), mg.NotAfter.Sub(mg.NotBefore))
	}
	if is := s.st.Certs[system.Management]; !is.RenewAt.Equal(mg.NotAfter.Add(-10 * 24 * time.Hour)) {
		t.Errorf("renew-before 10d: renews at %v, ends %v", is.RenewAt, mg.NotAfter)
	}
}
