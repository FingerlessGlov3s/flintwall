package system

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/schema"
)

// Paths of the certificate objects.
const (
	CertPath        = "/system/certificate"
	CAPath          = "/system/certificate/authority"
	MgmtCertPath    = "/system/certificate/management"
	ACMEAccountPath = "/system/certificate/acme-account"
	DNSUpdatePath   = "/system/certificate/dns-update"
	ChallengePath   = "/system/certificate/challenge"
	// Management is the word a service's certificate setting takes for the default leaf, the box
	// CA's certificate for the box's own names and addresses (A-322). No row may take the name.
	Management = "management"
)

func cf(name string, t schema.Type, def any, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: schema.Live, Group: "General", Help: help}
}

func cst(name, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: schema.String(1 << 17), Help: help}
}

// cnet is a status text the CA, or the far end of a challenge, chose: marked as from outside.
func cnet(name, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: schema.FromNetwork(schema.String(1 << 17)), Help: help}
}

func clist(name, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: schema.List(schema.String(1024), 0), Help: help}
}

func when(field string, is ...any) *schema.When { return &schema.When{Field: field, Is: is} }

var certName = schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a name: letters, digits, dots, dashes and underscores, starting with a letter or digit")

// SANType is one subject alternative name: a DNS name or wildcard, an address, or an email.
var SANType = sample(schema.Canonical(253, certs.CheckName), "fw.example.org")

// SamplePEM is a CA certificate for generated examples, made by OpenSSL for internal/certs' tests.
const SamplePEM = `-----BEGIN CERTIFICATE-----
MIIBjDCCATOgAwIBAgIUG23fEOM1JlsHp+oMNsdYKx3xbFMwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJVGVzdCBSb290MB4XDTI2MTEwNjEwNTEyM1oXDTM2MTEwMzEw
NTEyM1owFDESMBAGA1UEAwwJVGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEqR6GIOxQ4NZjATwoej+iACUhBl0lsuabUI9Ov3cAbg6v4qxYUFlDijLj
kkzlmmpYos320WDZrtRzKHjV995dh6NjMGEwHQYDVR0OBBYEFAGSeyvuW1EZjtV3
zT4TL1btb+XuMB8GA1UdIwQYMBaAFAGSeyvuW1EZjtV3zT4TL1btb+XuMA8GA1Ud
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0cAMEQCIHnv
/IdcvJeOi7/OiOxPV2YXBxZfrSUtUljO1G/5T9kkAiBVqWr7Xzv8+PRgbJWRT5mR
2wkciesteGdQaFu9xuBDJA==
-----END CERTIFICATE-----
`

// CertPEM is a certificate and its chain as PEM, read and written again in one spelling, leaf
// first. The links of the chain are checked here; trust and the key are checked at commit.
var CertPEM = schema.StringType{MaxLen: 1 << 17, Multiline: true, Sample: SamplePEM, Canon: func(s string) (string, error) {
	list, err := certs.ParseCerts([]byte(s))
	if err != nil {
		return "", errors.New("must be one or more certificates as PEM: " + err.Error())
	}
	ordered, err := certs.Order(list, nil)
	if err != nil {
		return "", err
	}
	if err := certs.CheckLinks(ordered); err != nil {
		return "", errors.New("E-CERT-6: " + err.Error())
	}
	for _, c := range ordered {
		if k := certs.SpecOf(c.PublicKey); k.Type == "rsa" && c.PublicKey.(*rsa.PublicKey).N.BitLen() < 2048 {
			return "", errors.New("E-CERT-7: an RSA key below 2048 bits")
		}
	}
	return certs.EncodeCerts(ordered), nil
}}

// PrivateKey is a certificate's key, stored as PKCS#8 PEM in the secret store. An encrypted key
// goes through import, which takes its passphrase.
var PrivateKey = schema.SecretType{Check: func(p []byte) error {
	_, err := certs.ParseKey(p, "")
	if err != nil {
		return errors.New("must be an unencrypted private key, PKCS#8, PKCS#1 or SEC1: an encrypted one goes through import, with its passphrase")
	}
	return nil
}, Canon: func(p []byte) []byte {
	k, err := certs.ParseKey(p, "")
	if err != nil {
		return p
	}
	out, err := certs.MarshalKey(k)
	if err != nil {
		return p
	}
	return out
}}

var keyType = schema.Enum("ec", "ed25519", "rsa")
var keySize = schema.Enum("auto", "prime256v1", "secp384r1", "secp521r1", "2048", "3072", "4096")
var usage = schema.Enum("digital-signature", "key-encipherment", "key-agreement", "tls-server", "tls-client")
var renewBefore = schema.Or(schema.Duration(time.Hour, 3650*24*time.Hour), "auto")

// ExpiryDefault is when a certificate's expiry is warned of, by default.
var ExpiryDefault = []any{"30d", "7d", "1d"}

// Certificate is one certificate and what it's for.
var Certificate = schema.Object{
	Path: CertPath, Title: "Certificates", Kind: schema.Collection, Key: "name",
	Help: "X.509 certificates and keys: issued by the box's own CA, self-signed, from an ACME CA, imported, or signed elsewhere from a request made here. A trusted row is a CA that peers are checked against.",
	Fields: []schema.Field{
		{Name: "name", Type: certName, Required: true, Impact: schema.Live, Group: "General", Help: "What services and other settings call it."},
		cf("source", schema.Enum("local-ca", "self-signed", "acme", "imported", "csr"), "local-ca", "Where the certificate comes from. local-ca, self-signed and acme are made and renewed by the core; imported and csr hold what's given."),
		cf("common-name", schema.String(64), nil, "The subject's common name. With none, the first name in subject-alt-name."),
		cf("subject-alt-name", schema.Set(SANType, 100), nil, "DNS names, wildcards, addresses and email addresses the certificate is for."),
		cf("organization", schema.String(64), nil, "The subject's organisation."),
		cf("unit", schema.String(64), nil, "The subject's organisational unit."),
		cf("locality", schema.String(64), nil, "The subject's locality."),
		cf("state", schema.String(64), nil, "The subject's state or province."),
		cf("country", schema.Matching(2, `^[A-Z]{2}$`, "must be a two-letter country code in capitals").WithSample("GB"), nil, "The subject's country."),
		cf("key-type", keyType, "ec", "The type of key to make: ec, ed25519 or rsa. Used for local-ca, self-signed, acme and csr rows; an imported row keeps its own key."),
		cf("key-size", keySize, "auto", "prime256v1, secp384r1 or secp521r1 for ec, 2048, 3072 or 4096 for rsa. auto is prime256v1, or 2048."),
		{Name: "days-valid", Type: schema.Int(1, 3650), Default: 397, Impact: schema.Live, Group: "General", When: when("source", "local-ca", "self-signed"),
			Help: "The lifetime of a certificate made here. Browsers take at most 825 days from a CA a user added, and 398 from a public one."},
		cf("key-usage", schema.Set(usage, 5), []any{"digital-signature", "tls-server"}, "What the key may be used for. key-encipherment applies to RSA keys only, and key-agreement to EC ones."),
		{Name: "renew-before", Type: renewBefore, Default: "auto", Impact: schema.Live, Group: "General", When: when("source", "local-ca", "self-signed", "acme"),
			Help: "How long before the end it's renewed. auto is once two thirds of its lifetime have gone. For acme, the CA's renewal information comes first."},
		cf("trusted", schema.Bool, false, "A CA that peers' certificates are checked against, such as an NTS server's or a syslog server's."),
		{Name: "certificate", Type: CertPEM, Impact: schema.Live, Group: "General", When: when("source", "imported", "csr"),
			Help: "The certificate and its chain, as PEM. For csr, the signed certificate, given with import-signed."},
		{Name: "private-key", Type: PrivateKey, Impact: schema.Live, Group: "General", When: when("source", "imported", "csr"),
			Help: "The key, write-only. For csr it's made here by create-csr. A trusted CA needs none."},
		cf("expiry-warning", schema.Set(schema.Duration(time.Hour, 3650*24*time.Hour), 8), ExpiryDefault, "When the certificate-expiring alarm is raised, before the end. Each later value raises its severity again, up to critical at the last, so an acknowledged alarm is heard again."),
		{Name: "acme-account", Type: schema.Ref(ACMEAccountPath), Impact: schema.Live, Group: "ACME", When: when("source", "acme"), Help: "The ACME account the certificate is ordered with."},
		{Name: "acme-challenge", Type: schema.Enum("http-01", "dns-01"), Default: "dns-01", Impact: schema.Live, Group: "ACME", When: when("source", "acme"),
			Help: "How each name is proved. http-01 opens port 80 to acme-http-zones while the CA checks, and dns-01 writes a TXT record by dynamic update."},
		{Name: "acme-http-zones", Type: schema.Set(schema.Ref("/firewall/zone"), 64), Impact: schema.Live, Group: "ACME", When: when("acme-challenge", "http-01"),
			Help: "The zones the CA's checks come from, given port 80 to the box only while a challenge is open."},
		{Name: "acme-dns-update", Type: schema.Ref(DNSUpdatePath), Impact: schema.Live, Group: "ACME", When: when("acme-challenge", "dns-01"),
			Help: "The dynamic update server that takes the challenge's TXT records."},
		{Name: "acme-profile", Type: schema.Matching(64, `^[A-Za-z0-9._-]+$`, "must be a profile's name"), Impact: schema.Live, Group: "ACME", When: when("source", "acme"),
			Help: "A profile the CA offers, such as a short-lived one. Empty is the CA's default."},
		{Name: "acme-preferred-chain", Type: schema.String(256), Impact: schema.Live, Group: "ACME", When: when("source", "acme"),
			Help: "The common name of the root a chain should end at, when the CA offers more than one. Empty takes the CA's default."},
		{Name: "acme-reuse-key", Type: schema.Bool, Default: false, Impact: schema.Live, Group: "ACME", When: when("source", "acme"),
			Help: "Keep the key across renewals, for a peer that pins it. Otherwise each order has a new key."},
		{Name: "acme-renewal-info", Type: schema.Bool, Default: true, Impact: schema.Live, Group: "ACME", When: when("source", "acme"),
			Help: "Renew when the CA's renewal information says to (RFC 9773), when it offers it, rather than by renew-before alone."},
	},
	Status: []schema.StatusField{
		schema.StatusField{Name: "state", Type: schema.StateWords("ok=ok,waiting=warning,issuing=info,failed=error,expired=error,revoked=error,no-certificate=warning,disabled=off,unreadable=error").Detailed(), Help: "ok, waiting, issuing, failed, expired, revoked or no-certificate, and why."},
		cst("fingerprint", "SHA-256 of the certificate."),
		cst("serial-number", "As the issuer gave it."),
		cst("subject", "The subject's distinguished name."),
		cst("issuer", "The issuer's distinguished name."),
		clist("names", "The subject alternative names it holds."),
		cst("invalid-before", "When it starts, UTC."),
		cst("invalid-after", "When it ends, UTC."),
		schema.StatusField{Name: "expires-after", Type: schema.Timespan("s").OrUnlimited(), Help: "Time left."},
		cst("expired", "yes once it has ended."),
		cst("key-type", "The key's type and size."),
		cst("private-key", "is-set, or not-set."),
		cst("authority", "yes for a CA."),
		cst("akid", "Authority key identifier."),
		cst("skid", "Subject key identifier."),
		cst("chain-length", "Certificates held, the leaf first."),
		cst("chain-expires-after", "Time left on the certificate of the chain that ends first."),
		cst("chain-complete", "yes when the chain ends at a root it holds or a trusted row."),
		clist("in-use-by", "What uses it, and whether a new one is picked up live or with a restart."),
		cst("csr", "For csr, the request to send to a CA, as PEM."),
		schema.StatusField{Name: "last-issued", Type: schema.Time, Help: "When the core last made or received it."},
		cst("next-renewal", "When it will be renewed."),
		cst("renewal-from", "What decided next-renewal: renewal-info, renew-before, or none."),
		cst("acme-status", "idle, ordering, challenge, finalizing, rate-limited, failed or revoked."),
		cst("acme-order-url", "The URL of the last order at the CA."),
		cst("acme-last-attempt", "When an order was last tried."),
		cst("acme-last-result", "How the last order ended, such as issued or failed."),
		cnet("acme-last-error", "The CA's problem type and detail, or the local reason."),
		cst("acme-challenge-used", "The challenge each name was last proved by."),
		cst("acme-retry-after", "With a failure or the CA's rate limit, when it's tried again."),
		cst("acme-failures", "Orders that failed in a row."),
		cst("acme-renewal-window", "The CA's suggested renewal window."),
		cst("acme-renewal-explanation", "The CA's explanation URL, when it gives one."),
		cst("revoked", "yes, with the reason, once revoked."),
	},
	Actions: []schema.Action{
		{Name: "import", Scope: schema.ScopeObject, Result: schema.ResultCandidate, Help: "Stage a row from a certificate and key: PEM, DER, or PKCS#12 in base64, with the passphrase of an encrypted key or bundle.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Help: "The candidate to stage the row in. The CLI fills in the one it has open; empty makes a new one, which the result names."}, {Name: "name", Type: certName, Required: true, Help: "The new row's name."},
			{Name: "certificate", Type: schema.Text(1 << 17), Help: "The certificate and its chain, as PEM or base64 DER. Not used with pkcs12."}, {SecretText: true, Name: "private-key", Type: schema.Text(1 << 16), Help: "The private key, as PEM or base64 DER. Not needed for a trusted CA."},
			{SecretText: true, Name: "pkcs12", Type: schema.String(1 << 18), Help: "A PKCS#12 bundle in base64, holding the certificate, chain and key, in place of certificate and private-key."}, {SecretText: true, Name: "passphrase", Type: schema.String(1024), Help: "The passphrase of an encrypted key or bundle. Not stored."},
			{Name: "trusted", Type: schema.Bool, Help: "Make the row a trusted CA that peers are checked against."}}},
		{Name: "create-csr", Scope: schema.ScopeObject, Result: schema.ResultCandidate, Help: "Stage a csr row with a new key, made here. Its request is in status, to send to a CA, and the signed certificate comes back with import-signed.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Help: "The candidate to stage the row in. The CLI fills in the one it has open; empty makes a new one, which the result names."}, {Name: "name", Type: certName, Required: true, Help: "The new row's name."},
			{Name: "common-name", Type: schema.String(64), Help: "The request's subject common name."}, {Name: "subject-alt-name", Type: schema.List(SANType, 100), Help: "DNS names, addresses and email addresses the request asks for."},
			{Name: "key-type", Type: keyType, Help: "The new key's type: ec, ed25519 or rsa."}, {Name: "key-size", Type: keySize, Help: "The new key's size. auto picks one for the type."}}},
		{Name: "import-signed", Scope: schema.ScopeRow, Result: schema.ResultCandidate, Help: "Stage the signed certificate for a csr row. It must be for that row's key.", Args: []schema.Field{
			{Name: "candidate", Type: schema.String(64), Help: "The candidate holding the csr row. The CLI fills in the one it has open; empty makes a new one, which the result names."}, {Name: "certificate", Type: schema.Text(1 << 17), Required: true, Help: "The signed certificate and its chain, as PEM."}}},
		{Name: "export", Needs: "read", Also: []schema.Need{{Perm: "backup-secrets", When: "passphrase"}}, ReadOnly: true, Scope: schema.ScopeRow, Help: "The certificate and chain as PEM. With a passphrase, the key too, encrypted under it, which needs backup-secrets.", Args: []schema.Field{
			{SecretText: true, Name: "passphrase", Type: schema.String(1024), Help: "Include the private key, encrypted under this passphrase. Empty exports no key."}}},
		{Name: "renew", Impact: schema.ImpactDisrupts, Run: schema.RunJob, Scope: schema.ScopeRow, Help: "Make or order a new certificate now."},
		{Name: "revoke", Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Ask the ACME CA to revoke the certificate. A new one is ordered at once.", Args: []schema.Field{
			{Name: "reason", Type: schema.Enum("unspecified", "key-compromise", "superseded", "cessation-of-operation"), Help: "The reason code sent to the CA."}}},
	},
	Validate: validateCert,
}

func strsOf(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

func validateCert(c *schema.RowCheck) {
	src := c.Get("source").Str()
	if strings.EqualFold(c.Get("name").Str(), Management) {
		c.Error("E-CERT-1", "name", "reserved", "management is the word for the box's management certificate, so no row can be called it")
	}
	ks := certs.KeySpec{Type: c.Get("key-type").Str(), Size: c.Get("key-size").Str()}
	if err := ks.Check(); err != nil {
		c.Error("E-CERT-2", "key-size", "type", err.Error())
	}
	names := strsOf(c.Get("subject-alt-name"))
	switch src {
	case "local-ca", "self-signed", "csr":
		if c.Get("common-name").Str() == "" && len(names) == 0 {
			c.Error("E-CERT-3", "subject-alt-name", "no-name", "a certificate made here needs a common-name or a subject-alt-name")
		}
	case "imported":
		if c.Get("certificate").Str() == "" {
			c.Error("E-CERT-4", "certificate", "required", "an imported row needs its certificate")
		}
	}
	if src == "acme" {
		if c.Row.Get("acme-account").IsZero() {
			c.Error("E-CERT-8", "acme-account", "required", "an acme certificate needs an acme-account")
		} else if acct, ok := c.Config.Row(ACMEAccountPath, c.Get("acme-account").Str()); ok && !acct.Get("terms-agreed").Bool() {
			c.Error("E-ACME-1", "acme-account", "terms", "account "+acct.Get("name").Str()+" hasn't agreed to the CA's terms, so it can't order")
		}
		if len(names) == 0 {
			c.Error("E-CERT-9", "subject-alt-name", "no-name", "an acme certificate needs the names to order, in subject-alt-name")
		}
		ch := c.Get("acme-challenge").Str()
		for _, n := range names {
			switch {
			case strings.Contains(n, "@"):
				c.Error("E-CERT-10", "subject-alt-name", "email", "an ACME CA issues for DNS names and addresses, not "+n)
			case strings.HasPrefix(n, "*.") && ch == "http-01":
				c.Error("E-CERT-11", "acme-challenge", "wildcard", "a wildcard such as "+n+" can only be proved by dns-01")
			}
			if _, err := netip.ParseAddr(n); err == nil && ch == "dns-01" {
				c.Error("E-CERT-12", "acme-challenge", "address", "an address such as "+n+" can't be proved by dns-01: use http-01 (RFC 8738)")
			}
		}
		if ch == "http-01" {
			if len(c.Get("acme-http-zones").Items()) == 0 {
				c.Error("E-CERT-13", "acme-http-zones", "required", "http-01 needs the zones the CA's checks come from")
			}
			c.Warn("W-CERT-2", "acme-challenge", "port-80", "http-01 needs port 80 on the box reachable from the CA, which this opens to acme-http-zones while a challenge is open")
		}
		if ch == "dns-01" {
			if c.Row.Get("acme-dns-update").IsZero() {
				c.Error("E-CERT-14", "acme-dns-update", "required", "dns-01 needs an acme-dns-update server")
			} else if u, ok := c.Config.Row(DNSUpdatePath, c.Get("acme-dns-update").Str()); ok {
				zone := u.Get("zone").Str()
				for _, n := range names {
					if !nameWithin("_acme-challenge."+strings.TrimPrefix(n, "*."), zone) {
						c.Error("E-CERT-15", "subject-alt-name", "zone", n+"'s challenge record isn't in zone "+zone)
					}
				}
			}
		}
	}
	if c.Get("key-type").Str() == "ed25519" && slices.Contains(strsOf(c.Get("key-usage")), "tls-server") && src != "imported" {
		c.Warn("W-CERT-3", "key-type", "browsers", "browsers don't take an Ed25519 TLS server certificate")
	}
	if pemText := c.Get("certificate").Str(); pemText != "" {
		list, err := certs.ParseCerts([]byte(pemText))
		if err == nil {
			in := certs.Describe(list, trustedRoots(c.Config))
			if c.Get("trusted").Bool() && !list[0].IsCA {
				c.Warn("W-CERT-4", "trusted", "not-ca", "a trusted row that isn't a CA is trusted only as itself")
			}
			if !in.ChainComplete && !c.Get("trusted").Bool() {
				c.Notice("N-CERT-1", "certificate", "chain", "the chain doesn't end at a root it holds or a trusted row: peers need its root already")
			}
			for _, w := range strsOf(c.Get("expiry-warning")) {
				d, _ := schema.ParseDuration(w)
				if time.Until(in.ChainNotAfter) < d {
					c.Warn("W-CERT-1", "certificate", "expiring", "the chain ends at "+in.ChainNotAfter.Format(time.RFC3339)+", within "+w)
					break
				}
			}
		}
	}
	if c.Get("disabled").Bool() {
		if who := referencedAsTrusted(c.Config, c.Row.ID); len(who) > 0 {
			c.Warn("W-CERT-6", "disabled", "still-named", "this row is disabled, so "+strings.Join(who, ", ")+" no longer trust it, and what they connect to fails until they stop naming it or it is enabled")
		}
	}
	if src == "imported" && c.Row.Get("private-key").IsZero() && !c.Get("trusted").Bool() {
		c.Notice("N-CERT-2", "private-key", "none", "with no key, nothing can serve with this certificate: it can only be trusted")
	}
}

// nameWithin says whether a DNS name is a zone or under it.
func nameWithin(n, zone string) bool {
	n = strings.TrimSuffix(strings.ToLower(n), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	return n == zone || strings.HasSuffix(n, "."+zone)
}

// TrustedPEM is the certificate a reference to a trusted row gives, and "" for a row that can't be
// trusted: one that is disabled, or that isn't marked trusted. Every reader of a trusted
// reference (a resolver, NTS, an ACME account, the updater and a registry) asks here, so disabling a
// row stops it everywhere at once, and none takes a row that is only a certificate for a root.
func TrustedPEM(r interface{ Get(string) schema.Value }) string {
	if r.Get("disabled").Bool() || !r.Get("trusted").Bool() {
		return ""
	}
	return r.Get("certificate").Str()
}

// trustRefs are the places a row can be named as trusted: where, which field and what to call it.
var trustRefs = []struct{ path, field, what string }{
	{ACMEAccountPath, "trusted-certs", "an ACME account"},
	{"/system/update", "source-ca", "the update source"},
	{"/container/registry", "ca-certificate", "a container registry"},
	{LoggingActionPath, "ca-certificate", "a log action"},
	{"/ip/dns", "trusted-certs", "the resolver"},
	{"/system/ntp/client", "trusted-certs", "NTS"},
	{"/system/ntp/client/server", "trusted-certs", "an NTS source"},
}

// referencedAsTrusted says what names a row as a trusted CA.
func referencedAsTrusted(cfg *schema.Config, id string) []string {
	var out []string
	for _, ref := range trustRefs {
		for _, r := range cfg.Rows(ref.path) {
			hit := r.Get(ref.field).Str() == id
			for _, it := range r.Get(ref.field).Items() {
				hit = hit || it.Str() == id
			}
			if hit && !slices.Contains(out, ref.what) {
				out = append(out, ref.what)
			}
		}
	}
	return out
}

// trustedRoots are the trusted rows' certificates.
func trustedRoots(cfg *schema.Config) []*x509.Certificate {
	var out []*x509.Certificate
	for _, r := range cfg.Rows(CertPath) {
		if TrustedPEM(r) == "" {
			continue
		}
		if list, err := certs.ParseCerts([]byte(r.Get("certificate").Str())); err == nil {
			out = append(out, list...)
		}
	}
	return out
}

// Authority is the box-local CA (A-322): made on first start, with a key that never leaves the core.
var Authority = schema.Object{
	Path: CAPath, Title: "Box CA", Kind: schema.Singleton,
	Help: "The box's own CA, made on first start. It issues the management certificate and local-ca rows, so installing it once in a browser removes the warning for good. Its key never leaves the core. A change here takes effect at rotate.",
	Fields: []schema.Field{
		cf("common-name", schema.String(64), nil, "The CA's name. Empty is Flintwall CA, with the box's name and the date it was made."),
		cf("key-type", schema.Enum("ec", "rsa"), "ec", "The CA key's type: ec or rsa. Applies at rotate."),
		cf("key-size", keySize, "auto", "As a certificate's key-size."),
		{Name: "days-valid", Type: schema.Int(365, 7300), Default: 3650, Impact: schema.Live, Group: "General", Help: "The CA's lifetime in days, 365 to 7300. A longer one means a browser need not be given a new CA as often. Applies at rotate."},
		cf("name-constraints", schema.Bool, true, "Limit what the CA can issue for to the box's own names and addresses, so a browser that trusts it trusts nothing else it might sign."),
		cf("permitted-names", schema.Set(PermittedType, 64), nil, "DNS suffixes and prefixes permitted beside the box's own, such as a domain or a network it will move to."),
	},
	Status: []schema.StatusField{
		cst("fingerprint", "SHA-256 of the CA's certificate, to check against what a browser shows."),
		cst("subject", "The CA's name."),
		cst("serial-number", "Its serial number."),
		cst("invalid-before", "When it starts, UTC."),
		cst("invalid-after", "When it ends, UTC."),
		schema.StatusField{Name: "expires-after", Type: schema.Timespan("s").OrUnlimited(), Help: "Time left."},
		cst("key-type", "The key's type and size."),
		cst("constrained", "yes when the certificate has name constraints."),
		clist("permitted", "The names and prefixes the certificate permits."),
		cst("certificate", "The CA's certificate as PEM, to install in a browser."),
		cst("differs-from-config", "What's set here that the CA in use doesn't have yet, until rotate."),
		cst("issued", "Certificates in use that it signed."),
		schema.StatusField{Name: "created", Type: schema.Time, Help: "When it was made."},
	},
	Actions: []schema.Action{
		{Name: "rotate", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Make a new CA from these settings, and issue every certificate it signs again. Browsers that trusted the old one have to be given the new one."},
		{Name: "export", Shows: schema.ShowsLines, ShowsKey: "certificate", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "The CA's certificate as PEM. Its key is never exported."},
	},
	Validate: func(c *schema.RowCheck) {
		ks := certs.KeySpec{Type: c.Get("key-type").Str(), Size: c.Get("key-size").Str()}
		if err := ks.Check(); err != nil {
			c.Error("E-CERT-2", "key-size", "type", err.Error())
		}
		if !c.Get("name-constraints").Bool() {
			c.Warn("W-CERT-5", "name-constraints", "off", "with no name constraints, a browser that trusts this CA trusts anything it signs, for any site")
		}
	},
}

// PermittedType is a CA name constraint: a DNS suffix, or an address prefix.
var PermittedType = sample(schema.Canonical(253, func(s string) (string, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), nil
	}
	if strings.Contains(s, "/") {
		return "", errors.New("must be a DNS suffix such as example.org, or a prefix such as 2001:db8::/32")
	}
	n, err := certs.CheckName(strings.TrimPrefix(s, "."))
	if err != nil || strings.Contains(n, "@") || strings.HasPrefix(n, "*") {
		return "", errors.New("must be a DNS suffix such as example.org, or a prefix such as 2001:db8::/32")
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return "", errors.New("an address needs a prefix length, such as 192.0.2.1/32")
	}
	return n, nil
}), "example.org")

// MgmtCert is the default leaf: the box CA's certificate for the box's own names and addresses,
// made again when they change.
var MgmtCert = schema.Object{
	Path: MgmtCertPath, Title: "Management certificate", Kind: schema.Singleton,
	Help: "The certificate management services use unless told otherwise, issued by the box CA for the box's name and the addresses of zones with management. It's made again, with no commit, when those change.",
	Fields: []schema.Field{
		cf("include-host-name", schema.Bool, true, "The box's name from /system/identity."),
		cf("include-addresses", schema.Bool, true, "The addresses of interfaces in zones with any management service, as /ip/address has them."),
		cf("extra-names", schema.Set(SANType, 32), nil, "More DNS names and addresses, such as the box's name in a domain."),
		cf("key-type", schema.Enum("ec", "rsa"), "ec", "The key's type. Browsers take no Ed25519 server certificate."),
		cf("key-size", keySize, "auto", "As a certificate's key-size."),
		{Name: "days-valid", Type: schema.Int(1, 825), Default: 397, Impact: schema.Live, Group: "General", Help: "Its lifetime: browsers take at most 825 days from a CA a user added."},
		cf("renew-before", renewBefore, "auto", "How long before the end it's made again. auto is two thirds of the way through."),
	},
	Status: []schema.StatusField{
		cst("state", "ok, or why it couldn't be made."),
		cst("fingerprint", "SHA-256 of the certificate."),
		cst("serial-number", "Its serial number."),
		cst("subject", "Its subject."),
		cst("issuer", "The box CA."),
		clist("names", "The DNS names and addresses the certificate holds."),
		clist("uncovered", "Names the box CA's constraints don't permit, so they're left out."),
		cst("invalid-before", "When it starts, UTC."),
		cst("invalid-after", "When it ends, UTC."),
		schema.StatusField{Name: "expires-after", Type: schema.Timespan("s").OrUnlimited(), Help: "Time left."},
		cst("key-type", "The key's type and size."),
		cst("certificate", "The certificate as PEM."),
		schema.StatusField{Name: "last-issued", Type: schema.Time, Help: "When it was last made."},
		cst("issued-because", "Why it was last made: first start, names changed, renewal, rotate or asked for."),
		cst("next-renewal", "When it will be made again."),
		clist("in-use-by", "What uses it."),
	},
	Actions: []schema.Action{
		{Name: "renew", Impact: schema.ImpactDisrupts, Run: schema.RunJob, Scope: schema.ScopeObject, Help: "Make it again now."},
		{Name: "export", Shows: schema.ShowsLines, ShowsKey: "certificate", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "The certificate and the box CA's, as PEM. The key isn't exported."},
	},
	Validate: func(c *schema.RowCheck) {
		ks := certs.KeySpec{Type: c.Get("key-type").Str(), Size: c.Get("key-size").Str()}
		if err := ks.Check(); err != nil {
			c.Error("E-CERT-2", "key-size", "type", err.Error())
		}
		if !c.Get("include-host-name").Bool() && !c.Get("include-addresses").Bool() && len(c.Get("extra-names").Items()) == 0 {
			c.Error("E-CERT-3", "extra-names", "no-name", "with no host name, no addresses and no extra names, the certificate would name nothing")
		}
	},
}

// EmailType is an ACME account's contact.
var EmailType = sample(schema.Canonical(254, func(s string) (string, error) {
	s = strings.TrimPrefix(s, "mailto:")
	n, err := certs.CheckName(s)
	if err != nil || !strings.Contains(n, "@") {
		return "", errors.New("must be an email address")
	}
	return n, nil
}), "ops@example.org")

// EABKey is an External Account Binding HMAC key, as base64url, the form CAs give it in.
var EABKey = schema.SecretType{Check: func(p []byte) error {
	if _, err := DecodeEAB(string(p)); err != nil {
		return err
	}
	return nil
}}

// DecodeEAB reads an EAB key, with or without padding, in either base64 alphabet.
func DecodeEAB(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) >= 16 {
			return b, nil
		}
	}
	return nil, errors.New("must be the CA's HMAC key, base64 of 16 bytes or more")
}

// ACMEAccount is an account at an ACME CA.
var ACMEAccount = schema.Object{
	Path: ACMEAccountPath, Title: "ACME accounts", Kind: schema.Collection, Key: "name",
	Help: "An account at an ACME CA, registered when a certificate first needs it. Its key is made by the core and never leaves it. No CA is assumed: the directory is always named.",
	Fields: []schema.Field{
		{Name: "name", Type: certName, Required: true, Impact: schema.Live, Group: "General", Help: "What certificates call it."},
		{Name: "directory-url", Type: URLType, Required: true, Impact: schema.Live, Group: "General", Help: "The CA's ACME directory, over HTTPS."},
		cf("contact", schema.Set(EmailType, 8), nil, "Email addresses the CA may write to about the account."),
		cf("key-algorithm", schema.Enum("es256", "es384", "rs256"), "es256", "The account key's algorithm. A change rolls the key over at the CA."),
		cf("terms-agreed", schema.Bool, false, "Agree to the CA's terms of service, which status links to. An account can't register without it."),
		cf("eab-key-id", schema.String(256), nil, "External Account Binding: the key id the CA gave, for a CA that needs one."),
		{Name: "eab-hmac-key", Type: EABKey, Impact: schema.Live, Group: "General", Help: "External Account Binding: the HMAC key the CA gave, write-only."},
		cf("trusted-certs", schema.Set(schema.Ref(CertPath), 16), nil, "Trusted rows the CA's HTTPS server is checked against, for a private CA. Empty is the system's CA bundle."),
	},
	Status: []schema.StatusField{
		schema.StatusField{Name: "state", Type: schema.StateWords("unregistered=off,valid=ok,deactivated=off,failed=error").Detailed(), Help: "unregistered, valid, deactivated or failed, and why."},
		cst("account-url", "The account's URL at the CA."),
		clist("contact", "Contacts as the CA holds them."),
		cst("terms-of-service", "The CA's terms, from its directory."),
		cst("website", "The CA's website, from its directory."),
		clist("profiles", "Profiles the CA offers."),
		cst("renewal-info", "yes when the CA offers renewal information (RFC 9773)."),
		cst("external-account-required", "yes when the CA needs External Account Binding."),
		cst("key-algorithm", "The key the account has at the CA."),
		cst("registered", "When it was registered."),
		cnet("last-error", "The CA's last refusal."),
	},
	Actions: []schema.Action{
		{Name: "deactivate", Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Deactivate the account at the CA, for good. A certificate that needs it registers a new one."},
		{Name: "rotate-key", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Roll the account key over at the CA to a new one."},
	},
	Validate: func(c *schema.RowCheck) {
		if c.Get("eab-key-id").Str() != "" && c.Row.Get("eab-hmac-key").IsZero() {
			c.Error("E-ACME-2", "eab-hmac-key", "required", "an eab-key-id needs its eab-hmac-key")
		}
		if c.Get("eab-key-id").Str() == "" && !c.Row.Get("eab-hmac-key").IsZero() {
			c.Error("E-ACME-2", "eab-key-id", "required", "an eab-hmac-key needs its eab-key-id")
		}
		if !c.Get("terms-agreed").Bool() {
			c.Notice("N-ACME-1", "terms-agreed", "terms", "until terms-agreed=yes, the account can't register, and nothing can be ordered with it")
		}
	},
}

// URLType is an https URL.
var URLType = sample(schema.Canonical(1024, func(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("must be an https URL")
	}
	return u.String(), nil
}), "https://acme.example.org/directory")

// DNSNameType is a DNS name, not a wildcard.
var DNSNameType = sample(schema.Canonical(253, func(s string) (string, error) {
	n, err := certs.CheckName(s)
	if err != nil || strings.Contains(n, "@") || strings.HasPrefix(n, "*") {
		return "", errors.New("must be a DNS name")
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return "", errors.New("must be a DNS name")
	}
	return n, nil
}), "example.org")

// TSIGSecret is a TSIG key's secret, base64 as BIND's tsig-keygen writes it.
var TSIGSecret = schema.SecretType{Check: func(p []byte) error {
	if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(p))); err != nil || len(b) < 16 {
		return errors.New("must be the key's secret in base64, of 16 bytes or more, as tsig-keygen writes it")
	}
	return nil
}}

// DNSUpdate is a server that takes RFC 2136 updates for dns-01.
var DNSUpdate = schema.Object{
	Path: DNSUpdatePath, Title: "DNS update servers", Kind: schema.Collection, Key: "name",
	Help: "An authoritative DNS server that takes dynamic updates (RFC 2136) signed with TSIG, for ACME's dns-01. Other DNS hosts' APIs are addons.",
	Fields: []schema.Field{
		{Name: "name", Type: certName, Required: true, Impact: schema.Live, Group: "General", Help: "What certificates call it."},
		{Name: "server", Type: schema.IP, Required: true, Impact: schema.Live, Group: "General", Help: "The primary server's address, IPv4 or IPv6."},
		{Name: "port", Type: schema.Int(1, 65535), Default: 53, Impact: schema.Live, Group: "General", Help: "The server's DNS port, UDP or TCP."},
		{Name: "zone", Type: DNSNameType, Required: true, Impact: schema.Live, Group: "General", Help: "The zone the challenge records go in."},
		{Name: "tsig-key-name", Type: DNSNameType, Required: true, Impact: schema.Live, Group: "General", Help: "The TSIG key's name, as the server has it."},
		cf("tsig-algorithm", schema.Enum("hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512"), "hmac-sha256", "The TSIG algorithm."),
		{Name: "tsig-secret", Type: TSIGSecret, Impact: schema.Live, Group: "General", Help: "The TSIG key's secret, write-only."},
		cf("transport", schema.Enum("udp", "tcp"), "udp", "udp, with TCP when a reply is cut short, or TCP alone."),
		cf("ttl", schema.Int(1, 86400).In("s"), 60, "The challenge record's TTL."),
		cf("check-visible", schema.Bool, true, "Ask the server for the record before telling the CA, so a slow server can't fail the challenge."),
		cf("propagation-delay", schema.Duration(0, time.Hour), "0s", "How long to wait after that, for secondaries the CA may ask instead."),
	},
	Status: []schema.StatusField{
		schema.StatusField{Name: "last-update", Type: schema.Time, Help: "When an update was last sent."},
		cst("last-result", "What the server said."),
		cnet("last-error", "The last refusal, with its rcode and TSIG error."),
		cst("updates", "Updates sent."),
		cst("failures", "Updates refused or unanswered."),
	},
	Actions: []schema.Action{
		{Name: "test", Scope: schema.ScopeRow, Help: "Add a TXT record at _flintwall-test in the zone, read it back, and take it away, to check the key and the server's policy."},
	},
	Validate: func(c *schema.RowCheck) {
		if c.Row.Get("tsig-secret").IsZero() {
			c.Error("E-DNSUP-1", "tsig-secret", "required", "an update needs the TSIG key's secret")
		}
	},
}

// Challenge is an ACME challenge being answered now, with what it opened.
var Challenge = schema.Object{
	Path: ChallengePath, Title: "ACME challenges", Kind: schema.Collection, View: true,
	Help: "Challenges open now. An http-01 challenge is also an implicit firewall row, acme-http-01, giving its zones port 80 to the box until the CA has checked.",
	Status: []schema.StatusField{
		cst("certificate", "The certificate being ordered."),
		cst("identifier", "The name or address being proved."),
		cst("type", "http-01 or dns-01."),
		clist("zones", "For http-01, the zones given port 80."),
		cst("record", "For dns-01, the TXT record's name."),
		cst("state", "What it's waiting for."),
		schema.StatusField{Name: "started", Type: schema.Time, Help: "When it opened."},
	},
}

// CertObjects are the certificate objects, for the registry.
func CertObjects() []*schema.Object {
	return []*schema.Object{&Certificate, &Authority, &MgmtCert, &ACMEAccount, &DNSUpdate, &Challenge}
}
