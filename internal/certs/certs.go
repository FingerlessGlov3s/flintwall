// Package certs is the X.509 work behind /system/certificate: keys, the box-local CA and the
// certificates it issues, self-signed certificates, CSRs, parsing what an operator imports, and
// what status says about a certificate. Everything here is pure apart from reading randomness, so
// the schema's validation and the subsystem share it.
package certs

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// KeySpec is a key's type and size, as the schema has them: ec with prime256v1, secp384r1 or
// secp521r1, rsa with 2048, 3072 or 4096, or ed25519. An empty or auto size is the type's default.
type KeySpec struct {
	Type string
	Size string
}

// Resolved gives the size auto stands for: prime256v1 for ec, 2048 for rsa.
func (k KeySpec) Resolved() KeySpec {
	if k.Type == "" {
		k.Type = "ec"
	}
	if k.Size == "" || k.Size == "auto" {
		switch k.Type {
		case "ec":
			k.Size = "prime256v1"
		case "rsa":
			k.Size = "2048"
		default:
			k.Size = ""
		}
	}
	if k.Type == "ed25519" {
		k.Size = ""
	}
	return k
}

// String is the spec as status shows it.
func (k KeySpec) String() string {
	r := k.Resolved()
	if r.Size == "" {
		return r.Type
	}
	return r.Type + " " + r.Size
}

// Check says whether a type and size go together.
func (k KeySpec) Check() error {
	r := k.Resolved()
	switch r.Type {
	case "ec":
		if !slices.Contains([]string{"prime256v1", "secp384r1", "secp521r1"}, r.Size) {
			return fmt.Errorf("an ec key's size is prime256v1, secp384r1 or secp521r1, not %s", r.Size)
		}
	case "rsa":
		if !slices.Contains([]string{"2048", "3072", "4096"}, r.Size) {
			return fmt.Errorf("an rsa key's size is 2048, 3072 or 4096, not %s", r.Size)
		}
	case "ed25519":
		if k.Size != "" && k.Size != "auto" {
			return errors.New("an ed25519 key has no size")
		}
	default:
		return fmt.Errorf("no key type %s", r.Type)
	}
	return nil
}

// GenerateKey makes a key.
func GenerateKey(k KeySpec) (crypto.Signer, error) {
	if err := k.Check(); err != nil {
		return nil, err
	}
	r := k.Resolved()
	switch r.Type {
	case "ec":
		curve := map[string]elliptic.Curve{"prime256v1": elliptic.P256(), "secp384r1": elliptic.P384(), "secp521r1": elliptic.P521()}[r.Size]
		return ecdsa.GenerateKey(curve, rand.Reader)
	case "rsa":
		bits := map[string]int{"2048": 2048, "3072": 3072, "4096": 4096}[r.Size]
		return rsa.GenerateKey(rand.Reader, bits)
	default:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	}
}

// SpecOf says what a public key is, in the schema's words.
func SpecOf(pub crypto.PublicKey) KeySpec {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return KeySpec{Type: "ec", Size: map[string]string{"P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1"}[p.Curve.Params().Name]}
	case *rsa.PublicKey:
		return KeySpec{Type: "rsa", Size: fmt.Sprint(p.N.BitLen())}
	case ed25519.PublicKey:
		return KeySpec{Type: "ed25519"}
	}
	return KeySpec{Type: "unknown"}
}

// MarshalKey writes a key as PKCS#8 PEM.
func MarshalKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ErrPassphrase says a key or bundle is encrypted and the passphrase given doesn't open it.
var ErrPassphrase = errors.New("the passphrase doesn't open it")

// ParseKey reads a private key: PKCS#8, PKCS#1 or SEC1, as PEM or DER, and an encrypted PKCS#8
// or a legacy encrypted PEM with its passphrase. The error never quotes the key.
func ParseKey(data []byte, passphrase string) (crypto.Signer, error) {
	data = bytes.TrimSpace(data)
	var der []byte
	kind := ""
	// encrypted is set once the data says it was encrypted: a wrong passphrase decrypts to garbage that
	// passes the padding check about one time in 256, and the garbage then fails to parse as a key.
	encrypted := false
	if b, _ := pem.Decode(data); b != nil {
		kind = b.Type
		der = b.Bytes
		//lint:ignore SA1019 a legacy encrypted PEM is still what some tools write, and the only way in for it.
		if x509.IsEncryptedPEMBlock(b) { //nolint:staticcheck
			if passphrase == "" {
				return nil, errors.New("the key is encrypted: give its passphrase")
			}
			plain, err := x509.DecryptPEMBlock(b, []byte(passphrase)) //nolint:staticcheck
			if err != nil {
				return nil, ErrPassphrase
			}
			der = plain
			encrypted = true
		}
	} else {
		der = data
	}
	if kind == "ENCRYPTED PRIVATE KEY" {
		if passphrase == "" {
			return nil, errors.New("the key is encrypted: give its passphrase")
		}
		plain, err := decryptPKCS8(der, []byte(passphrase), nil)
		if err != nil {
			return nil, err
		}
		der = plain
		encrypted = true
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return asSigner(k)
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return asSigner(k)
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return asSigner(k)
	}
	if encrypted {
		// It was a key a moment ago, as its header says, so the passphrase is what failed.
		return nil, ErrPassphrase
	}
	return nil, errors.New("not a private key in PKCS#8, PKCS#1 or SEC1 form")
}

func asSigner(k any) (crypto.Signer, error) {
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("a key of a type that can't sign")
	}
	if r, ok := k.(*rsa.PrivateKey); ok && r.N.BitLen() < 2048 {
		return nil, fmt.Errorf("an RSA key of %d bits, below 2048", r.N.BitLen())
	}
	if e, ok := k.(*ecdsa.PrivateKey); ok {
		switch e.Curve.Params().Name {
		case "P-256", "P-384", "P-521":
		default:
			return nil, fmt.Errorf("an EC key on curve %s: only P-256, P-384 and P-521 are accepted", e.Curve.Params().Name)
		}
	}
	return s, nil
}

// ParseCerts reads certificates: one or more PEM blocks, or one DER certificate.
func ParseCerts(data []byte) ([]*x509.Certificate, error) {
	data = bytes.TrimSpace(data)
	var out []*x509.Certificate
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(out)+1, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 && len(data) > 0 && data[0] == 0x30 {
		c, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate in it")
	}
	return out, nil
}

// EncodeCerts writes certificates as PEM, in order.
func EncodeCerts(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

// KeyMatches says whether a key is the private half of a certificate's public key.
func KeyMatches(c *x509.Certificate, key crypto.Signer) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	e, ok := key.Public().(equaler)
	return ok && e.Equal(c.PublicKey)
}

// Order puts a set of certificates in chain order: the leaf, then each issuer. With a key, the
// leaf is the certificate the key belongs to. Certificates that aren't part of the leaf's chain
// are an error, as a bundle holding someone else's certificate is a mistake worth hearing about.
func Order(certs []*x509.Certificate, key crypto.Signer) ([]*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	leaf := -1
	if key != nil {
		for i, c := range certs {
			if KeyMatches(c, key) {
				leaf = i
				break
			}
		}
		if leaf < 0 {
			return nil, errors.New("the key isn't the key of any certificate given")
		}
	} else {
		// The one no other certificate names as its issuer.
		for i, c := range certs {
			issuesAnother := false
			for j, d := range certs {
				if i != j && bytes.Equal(d.RawIssuer, c.RawSubject) && d.CheckSignatureFrom(c) == nil {
					issuesAnother = true
				}
			}
			if !issuesAnother {
				leaf = i
				break
			}
		}
		if leaf < 0 {
			leaf = 0
		}
	}
	out := []*x509.Certificate{certs[leaf]}
	used := map[int]bool{leaf: true}
	for {
		cur := out[len(out)-1]
		if isSelfSigned(cur) {
			break
		}
		next := -1
		for i, c := range certs {
			if !used[i] && bytes.Equal(cur.RawIssuer, c.RawSubject) && cur.CheckSignatureFrom(c) == nil {
				next = i
				break
			}
		}
		if next < 0 {
			break
		}
		used[next] = true
		out = append(out, certs[next])
	}
	if len(used) != len(certs) {
		return nil, fmt.Errorf("%d of the certificates aren't in the leaf's chain", len(certs)-len(used))
	}
	return out, nil
}

func isSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

// Subject is the distinguished name's parts the schema has.
type Subject struct {
	CommonName, Organization, Unit, Locality, State, Country string
}

func (s Subject) name() pkix.Name {
	n := pkix.Name{CommonName: s.CommonName}
	add := func(v string, to *[]string) {
		if v != "" {
			*to = []string{v}
		}
	}
	add(s.Organization, &n.Organization)
	add(s.Unit, &n.OrganizationalUnit)
	add(s.Locality, &n.Locality)
	add(s.State, &n.Province)
	add(s.Country, &n.Country)
	return n
}

// Names is a certificate's subject alternative names, split by kind.
type Names struct {
	DNS    []string
	IPs    []netip.Addr
	Emails []string
}

var dnsName = regexp.MustCompile(`^(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)

// CheckName says whether one subject alternative name is a DNS name, possibly a wildcard, an
// address, or an email address. It's the one spelling stored: lower case, an address in RFC 5952
// form, and no trailing dot.
func CheckName(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", errors.New("an address with a zone can't be in a certificate")
		}
		return a.Unmap().String(), nil
	}
	if strings.Contains(s, "@") {
		local, domain, _ := strings.Cut(s, "@")
		if local == "" || !dnsName.MatchString(domain) || strings.ContainsAny(local, " \t\"") {
			return "", errors.New("not an email address")
		}
		return local + "@" + strings.ToLower(domain), nil
	}
	if len(s) > 253 || !dnsName.MatchString(s) {
		return "", errors.New("must be a DNS name, a wildcard such as *.example.org, an address or an email address")
	}
	return strings.TrimSuffix(strings.ToLower(s), "."), nil
}

// SplitNames sorts names into their kinds. Each must have passed CheckName.
func SplitNames(list []string) Names {
	var n Names
	for _, s := range list {
		switch {
		case strings.Contains(s, "@"):
			n.Emails = append(n.Emails, s)
		default:
			if a, err := netip.ParseAddr(s); err == nil {
				n.IPs = append(n.IPs, a)
			} else {
				n.DNS = append(n.DNS, s)
			}
		}
	}
	return n
}

func (n Names) ips() []net.IP {
	var out []net.IP
	for _, a := range n.IPs {
		out = append(out, net.IP(a.AsSlice()))
	}
	return out
}

// Usage is what a certificate is for, as key-usage words.
type Usage []string

func (u Usage) apply(t *x509.Certificate, pub crypto.PublicKey) {
	for _, w := range u {
		switch w {
		case "digital-signature":
			t.KeyUsage |= x509.KeyUsageDigitalSignature
		case "key-encipherment":
			// Only an RSA key can encipher a key, and a browser refuses a certificate that says an
			// EC key does.
			if _, ok := pub.(*rsa.PublicKey); ok {
				t.KeyUsage |= x509.KeyUsageKeyEncipherment
			}
		case "key-agreement":
			if _, ok := pub.(*ecdsa.PublicKey); ok {
				t.KeyUsage |= x509.KeyUsageKeyAgreement
			}
		case "tls-server":
			t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		case "tls-client":
			t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}
	}
}

// LeafRequest is a certificate to make.
type LeafRequest struct {
	Subject  Subject
	Names    Names
	Usage    Usage
	Lifetime time.Duration
	Now      time.Time
}

func serial() (*big.Int, error) {
	// 128 random bits, positive, as CA/Browser Forum rules ask for at least 64.
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b), nil
}

func skid(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum(der)
	return sum[:], nil
}

func (r LeafRequest) template(pub crypto.PublicKey) (*x509.Certificate, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	id, err := skid(pub)
	if err != nil {
		return nil, err
	}
	now := r.Now
	if now.IsZero() {
		now = time.Now()
	}
	// Backdated a little, so a client whose clock is a minute behind still takes it.
	t := &x509.Certificate{SerialNumber: sn, Subject: r.Subject.name(), NotBefore: now.Add(-5 * time.Minute).UTC(),
		NotAfter: now.Add(r.Lifetime).UTC(), DNSNames: r.Names.DNS, IPAddresses: r.Names.ips(), EmailAddresses: r.Names.Emails,
		SubjectKeyId: id, BasicConstraintsValid: true}
	r.Usage.apply(t, pub)
	return t, nil
}

// SelfSigned makes a self-signed certificate for a key.
func SelfSigned(r LeafRequest, key crypto.Signer) (*x509.Certificate, error) {
	t, err := r.template(key.Public())
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// Issue makes a certificate for a public key, signed by a CA.
func Issue(r LeafRequest, pub crypto.PublicKey, ca *x509.Certificate, caKey crypto.Signer) (*x509.Certificate, error) {
	t, err := r.template(pub)
	if err != nil {
		return nil, err
	}
	if t.NotAfter.After(ca.NotAfter) {
		// A certificate can't outlive its issuer and still verify.
		t.NotAfter = ca.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca, pub, caKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// Constraints are a CA's name constraints: the DNS suffixes and address ranges it may issue for.
type Constraints struct {
	DNS      []string
	Prefixes []netip.Prefix
}

// Permits says whether the constraints allow a set of names.
func (c Constraints) Permits(n Names) error {
	for _, d := range n.DNS {
		if !c.permitsDNS(d) {
			return fmt.Errorf("%s isn't within the CA's permitted names", d)
		}
	}
	for _, a := range n.IPs {
		ok := false
		for _, p := range c.Prefixes {
			ok = ok || p.Contains(a)
		}
		if !ok {
			return fmt.Errorf("%s isn't within the CA's permitted addresses", a)
		}
	}
	if len(n.Emails) > 0 {
		return errors.New("the CA's constraints permit no email addresses")
	}
	return nil
}

func (c Constraints) permitsDNS(d string) bool {
	d = strings.TrimPrefix(d, "*.")
	for _, s := range c.DNS {
		s = strings.TrimPrefix(s, ".")
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

// CARequest is a CA to make.
type CARequest struct {
	CommonName  string
	Lifetime    time.Duration
	Constrained bool
	Constraints Constraints
	Now         time.Time
}

// NewCA makes a CA certificate for a key. It may sign server and client certificates only, with
// no CA beneath it, and with constraints, only for the names they permit.
func NewCA(r CARequest, key crypto.Signer) (*x509.Certificate, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	id, err := skid(key.Public())
	if err != nil {
		return nil, err
	}
	now := r.Now
	if now.IsZero() {
		now = time.Now()
	}
	t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: r.CommonName}, NotBefore: now.Add(-5 * time.Minute).UTC(),
		NotAfter: now.Add(r.Lifetime).UTC(), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature, SubjectKeyId: id,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if r.Constrained {
		t.PermittedDNSDomainsCritical = true
		// A kind with no subtree is unconstrained (RFC 5280 4.2.1.10), so a kind with nothing
		// permitted gets a subtree nothing is in: .invalid can't be a real name (RFC 6761), and
		// no certificate names the unspecified address.
		t.PermittedDNSDomains = r.Constraints.DNS
		if len(t.PermittedDNSDomains) == 0 {
			t.PermittedDNSDomains = []string{"invalid"}
		}
		prefixes := r.Constraints.Prefixes
		if len(prefixes) == 0 {
			prefixes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/32"), netip.MustParsePrefix("::/128")}
		}
		for _, p := range prefixes {
			t.PermittedIPRanges = append(t.PermittedIPRanges, &net.IPNet{IP: net.IP(p.Masked().Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
		}
		t.PermittedEmailAddresses = []string{"invalid"}
		t.PermittedURIDomains = []string{"invalid"}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// ConstraintsOf reads a CA certificate's name constraints. ok is false with none.
func ConstraintsOf(c *x509.Certificate) (Constraints, bool) {
	if len(c.PermittedDNSDomains) == 0 && len(c.PermittedIPRanges) == 0 {
		return Constraints{}, false
	}
	out := Constraints{DNS: slices.Clone(c.PermittedDNSDomains)}
	for _, n := range c.PermittedIPRanges {
		if a, ok := netip.AddrFromSlice(n.IP); ok {
			bits, _ := n.Mask.Size()
			out.Prefixes = append(out.Prefixes, netip.PrefixFrom(a.Unmap(), bits))
		}
	}
	return out, true
}

// CSR makes a certificate signing request for a key.
func CSR(key crypto.Signer, s Subject, n Names) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: s.name(), DNSNames: n.DNS,
		IPAddresses: n.ips(), EmailAddresses: n.Emails}, key)
	if err != nil {
		return nil, err
	}
	return der, nil
}

// CSRPEM is CSR as PEM.
func CSRPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// Fingerprint is the SHA-256 of a certificate's DER, in colon-separated hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return colonHex(sum[:])
}

func colonHex(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// Info is what status says about a chain.
type Info struct {
	Fingerprint, Serial, Subject, Issuer string
	NotBefore, NotAfter                  time.Time
	KeyType                              string
	Authority                            bool
	AKID, SKID                           string
	Names                                []string
	// ChainNotAfter is the earliest end of any certificate in the chain, as an intermediate can
	// expire before the leaf.
	ChainNotAfter time.Time
	// ChainComplete says the chain ends at a self-signed root that's in it, or at one of roots.
	ChainComplete bool
}

// Describe reads a chain, leaf first. roots are certificates the chain may end at without
// carrying them, such as trusted rows.
func Describe(chain []*x509.Certificate, roots []*x509.Certificate) Info {
	c := chain[0]
	in := Info{Fingerprint: Fingerprint(c), Serial: colonHex(c.SerialNumber.Bytes()), Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(), KeyType: SpecOf(c.PublicKey).String(), Authority: c.IsCA,
		AKID: colonHex(c.AuthorityKeyId), SKID: colonHex(c.SubjectKeyId), ChainNotAfter: c.NotAfter.UTC()}
	in.Names = append(in.Names, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			in.Names = append(in.Names, a.Unmap().String())
		}
	}
	in.Names = append(in.Names, c.EmailAddresses...)
	for _, x := range chain[1:] {
		if x.NotAfter.Before(in.ChainNotAfter) {
			in.ChainNotAfter = x.NotAfter.UTC()
		}
	}
	top := chain[len(chain)-1]
	in.ChainComplete = isSelfSigned(top)
	if !in.ChainComplete {
		for _, r := range roots {
			if bytes.Equal(top.RawIssuer, r.RawSubject) && top.CheckSignatureFrom(r) == nil {
				in.ChainComplete = true
				if r.NotAfter.Before(in.ChainNotAfter) {
					in.ChainNotAfter = r.NotAfter.UTC()
				}
			}
		}
	}
	return in
}

// CheckLinks says whether each certificate of a chain is signed by the next one, so an import
// that has the order or an issuer wrong is refused, whatever trust it ends at.
func CheckLinks(chain []*x509.Certificate) error {
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return fmt.Errorf("certificate %d isn't signed by certificate %d: %v", i+1, i+2, err)
		}
	}
	return nil
}

// Verify checks a leaf against roots, with the intermediates given, for TLS server use.
func Verify(chain []*x509.Certificate, roots []*x509.Certificate, name string, now time.Time) error {
	rp, ip := x509.NewCertPool(), x509.NewCertPool()
	for _, r := range roots {
		rp.AddCert(r)
	}
	for _, c := range chain[1:] {
		ip.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: rp, Intermediates: ip, DNSName: name, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}
