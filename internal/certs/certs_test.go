package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The files in testdata were made by OpenSSL 3 on Alpine 3.24, for these tests only, with a
// throwaway CA: a P-256 leaf for pkcs12.example.org, bundled with its CA as PKCS#12 by default
// (PBES2, AES-256-CBC, a SHA-256 MAC) and with -legacy (RC2 and 3DES, a SHA-1 MAC), the leaf's key
// as an encrypted PKCS#8, and an RSA key as a legacy encrypted PEM. The passphrase is test-only.
// So what's read here was written by another implementation, not by this one.

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeysOfEveryKind(t *testing.T) {
	for _, k := range []KeySpec{{"ec", "auto"}, {"ec", "secp384r1"}, {"ec", "secp521r1"}, {"rsa", "2048"}, {"ed25519", ""}} {
		key, err := GenerateKey(k)
		if err != nil {
			t.Fatalf("%v: %v", k, err)
		}
		if got := SpecOf(key.Public()); got.String() != k.String() {
			t.Errorf("%v made a %v", k, got)
		}
		pem, err := MarshalKey(key)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseKey(pem, "")
		if err != nil || SpecOf(back.Public()).String() != k.String() {
			t.Errorf("%v back: %v %v", k, back, err)
		}
		enc, err := EncryptKey(key, "pass phrase")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseKey(enc, "wrong"); !errors.Is(err, ErrPassphrase) {
			t.Errorf("%v: a wrong passphrase gave %v", k, err)
		}
		if back, err := ParseKey(enc, "pass phrase"); err != nil || SpecOf(back.Public()).String() != k.String() {
			t.Errorf("%v: encrypted and back: %v", k, err)
		}
	}
	for _, bad := range []KeySpec{{"ec", "2048"}, {"rsa", "prime256v1"}, {"rsa", "1024"}, {"ed25519", "4096"}, {"dsa", ""}} {
		if err := bad.Check(); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestKeysOpenSSLWrote(t *testing.T) {
	plain, err := ParseKey(read(t, "leaf.key"), "")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ParseKey(read(t, "leaf-enc.key"), "test-only")
	if err != nil {
		t.Fatalf("OpenSSL's encrypted PKCS#8: %v", err)
	}
	if !plain.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(enc.Public()) {
		t.Error("the encrypted key isn't the plain one")
	}
	if _, err := ParseKey(read(t, "leaf-enc.key"), "nope"); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a wrong passphrase: %v", err)
	}
	if _, err := ParseKey(read(t, "leaf-enc.key"), ""); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("no passphrase: %v", err)
	}
	rsaPlain, err := ParseKey(read(t, "rsa.key"), "")
	if err != nil {
		t.Fatal(err)
	}
	rsaEnc, err := ParseKey(read(t, "rsa-legacy.key"), "test-only")
	if err != nil {
		t.Fatalf("a legacy encrypted PEM: %v", err)
	}
	if !rsaPlain.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(rsaEnc.Public()) {
		t.Error("the legacy encrypted key isn't the plain one")
	}
	leaf, err := ParseCerts(read(t, "leaf.pem"))
	if err != nil || !KeyMatches(leaf[0], plain) {
		t.Fatalf("the leaf and its key: %v", err)
	}
	if KeyMatches(leaf[0], rsaPlain) {
		t.Error("another key matches the leaf")
	}
}

func TestPKCS12OpenSSLWrote(t *testing.T) {
	want, _ := ParseCerts(read(t, "leaf.pem"))
	ca, _ := ParseCerts(read(t, "ca.pem"))
	for _, f := range []string{"modern.p12", "legacy.p12"} {
		key, chain, err := DecodePKCS12(read(t, f), "test-only")
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if len(chain) != 2 || !chain[0].Equal(want[0]) || !chain[1].Equal(ca[0]) {
			t.Errorf("%s: the chain is %d certificates, not the leaf then its CA", f, len(chain))
		}
		if !KeyMatches(chain[0], key) {
			t.Errorf("%s: the key isn't the leaf's", f)
		}
		if _, _, err := DecodePKCS12(read(t, f), "wrong"); !errors.Is(err, ErrPassphrase) {
			t.Errorf("%s with the wrong passphrase: %v", f, err)
		}
	}
	if _, _, err := DecodePKCS12(read(t, "leaf.pem"), "test-only"); err == nil {
		t.Error("PEM read as PKCS#12")
	}
}

func TestCAAndItsConstraints(t *testing.T) {
	caKey, _ := GenerateKey(KeySpec{"ec", "auto"})
	cons := Constraints{DNS: []string{"example.org", "home.arpa"}, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}}
	ca, err := NewCA(CARequest{CommonName: "box CA", Lifetime: 10 * 365 * 24 * time.Hour, Constrained: true, Constraints: cons}, caKey)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ConstraintsOf(ca)
	if !ok || len(got.DNS) != 2 || len(got.Prefixes) != 2 || got.Prefixes[1].String() != "2001:db8::/32" {
		t.Errorf("constraints read back: %+v", got)
	}
	issue := func(names ...string) []*x509.Certificate {
		key, _ := GenerateKey(KeySpec{"ec", "auto"})
		var ns []string
		for _, n := range names {
			c, err := CheckName(n)
			if err != nil {
				t.Fatalf("%s: %v", n, err)
			}
			ns = append(ns, c)
		}
		leaf, err := Issue(LeafRequest{Subject: Subject{CommonName: names[0]}, Names: SplitNames(ns), Usage: Usage{"digital-signature", "tls-server"}, Lifetime: 90 * 24 * time.Hour}, key.Public(), ca, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return []*x509.Certificate{leaf}
	}
	roots := []*x509.Certificate{ca}
	now := time.Now()
	// Within: a name, a subdomain, and an address of each family.
	for _, n := range []string{"fw.example.org", "a.b.home.arpa", "192.0.2.1", "2001:db8::1"} {
		if err := Verify(issue(n), roots, n, now); err != nil {
			t.Errorf("%s inside the constraints: %v", n, err)
		}
	}
	// Outside: each of them changed only where it matters. Go's verifier is one reader; the lab
	// test has OpenSSL's.
	for _, n := range []string{"fw.example.com", "badexample.org", "198.51.100.1", "2001:db9::1"} {
		if err := Verify(issue(n), roots, n, now); err == nil {
			t.Errorf("%s outside the constraints verifies", n)
		}
		if err := cons.Permits(SplitNames([]string{n})); err == nil {
			t.Errorf("Permits lets %s through", n)
		}
	}
	// A CA with no IPv6 range permits no IPv6 address, and one with no names at all, none.
	onlyV4, _ := NewCA(CARequest{CommonName: "v4", Lifetime: time.Hour * 24, Constrained: true, Constraints: Constraints{Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}, caKey)
	key, _ := GenerateKey(KeySpec{"ec", "auto"})
	for _, n := range []string{"2001:db8::1", "fw.example.org"} {
		leaf, _ := Issue(LeafRequest{Names: SplitNames([]string{n}), Usage: Usage{"tls-server"}, Lifetime: time.Hour}, key.Public(), onlyV4, caKey)
		if err := Verify([]*x509.Certificate{leaf}, []*x509.Certificate{onlyV4}, n, now); err == nil {
			t.Errorf("%s verifies under a CA permitting only 192.0.2.0/24", n)
		}
	}
	leaf, _ := Issue(LeafRequest{Names: SplitNames([]string{"192.0.2.7"}), Usage: Usage{"tls-server"}, Lifetime: time.Hour}, key.Public(), onlyV4, caKey)
	if err := Verify([]*x509.Certificate{leaf}, []*x509.Certificate{onlyV4}, "192.0.2.7", now); err != nil {
		t.Errorf("the control, 192.0.2.7: %v", err)
	}
	// An unconstrained CA issues anything, as the control for the constraint itself.
	free, _ := NewCA(CARequest{CommonName: "free", Lifetime: time.Hour * 24}, caKey)
	leaf, _ = Issue(LeafRequest{Names: SplitNames([]string{"fw.example.com"}), Usage: Usage{"tls-server"}, Lifetime: time.Hour}, key.Public(), free, caKey)
	if err := Verify([]*x509.Certificate{leaf}, []*x509.Certificate{free}, "fw.example.com", now); err != nil {
		t.Errorf("an unconstrained CA: %v", err)
	}
	if _, ok := ConstraintsOf(free); ok {
		t.Error("an unconstrained CA reads as constrained")
	}
	// A leaf can't outlive its CA.
	long, _ := Issue(LeafRequest{Names: SplitNames([]string{"192.0.2.7"}), Lifetime: 1000 * 24 * time.Hour}, key.Public(), onlyV4, caKey)
	if long.NotAfter.After(onlyV4.NotAfter) {
		t.Error("a leaf outlives its CA")
	}
}

func TestOrderAndDescribe(t *testing.T) {
	caKey, _ := GenerateKey(KeySpec{"ec", "auto"})
	root, _ := NewCA(CARequest{CommonName: "root", Lifetime: 1000 * time.Hour}, caKey)
	key, _ := GenerateKey(KeySpec{"rsa", "2048"})
	leaf, _ := Issue(LeafRequest{Subject: Subject{CommonName: "a"}, Names: SplitNames([]string{"a.example.org", "2001:db8::5"}), Usage: Usage{"digital-signature", "key-encipherment", "tls-server"}, Lifetime: 2000 * time.Hour}, key.Public(), root, caKey)
	chain, err := Order([]*x509.Certificate{root, leaf}, key)
	if err != nil || chain[0] != leaf || chain[1] != root {
		t.Fatalf("order: %v", err)
	}
	if chain, _ := Order([]*x509.Certificate{root, leaf}, nil); chain[0] != leaf {
		t.Error("with no key, the leaf isn't first")
	}
	other, _ := GenerateKey(KeySpec{"ec", "auto"})
	if _, err := Order([]*x509.Certificate{leaf}, other); err == nil {
		t.Error("a key that isn't the leaf's is accepted")
	}
	stranger, _ := SelfSigned(LeafRequest{Names: SplitNames([]string{"x.example.org"}), Lifetime: time.Hour}, other)
	if _, err := Order([]*x509.Certificate{leaf, root, stranger}, key); err == nil {
		t.Error("a certificate from outside the chain is accepted")
	}
	in := Describe(chain, nil)
	if !in.ChainComplete || in.ChainNotAfter != root.NotAfter.UTC() || in.KeyType != "rsa 2048" || len(in.Names) != 2 || in.Names[1] != "2001:db8::5" {
		t.Errorf("describe: %+v", in)
	}
	if leaf.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		t.Error("key-encipherment left off an RSA key")
	}
	half := Describe([]*x509.Certificate{leaf}, nil)
	if half.ChainComplete {
		t.Error("a leaf alone is a complete chain")
	}
	if Describe([]*x509.Certificate{leaf}, []*x509.Certificate{root}).ChainComplete == false {
		t.Error("a leaf whose root is trusted isn't complete")
	}
	if err := CheckLinks([]*x509.Certificate{leaf, stranger}); err == nil {
		t.Error("a broken link passes")
	}
	if err := CheckLinks(chain); err != nil {
		t.Error(err)
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"FW.Example.ORG.": "fw.example.org", "*.example.org": "*.example.org", "2001:DB8:0::1": "2001:db8::1",
		"::ffff:192.0.2.1": "192.0.2.1", "ops@Example.org": "ops@example.org"} {
		if got, err := CheckName(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "a..b", "fe80::1%eth0", "-a.example.org", "a b", "@example.org", "a.*.example.org"} {
		if _, err := CheckName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRenewalTimes(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := FallbackRenewal(start, start.Add(90*24*time.Hour), 0); got != start.Add(60*24*time.Hour) {
		t.Errorf("90 days: %v", got)
	}
	if got := FallbackRenewal(start, start.Add(6*24*time.Hour), 0); got != start.Add(3*24*time.Hour) {
		t.Errorf("6 days: %v", got)
	}
	if got := FallbackRenewal(start, start.Add(90*24*time.Hour), 30*24*time.Hour); got != start.Add(60*24*time.Hour) {
		t.Errorf("30d before: %v", got)
	}
	if got := FallbackRenewal(start, start.Add(10*24*time.Hour), 30*24*time.Hour); got != start.Add(5*24*time.Hour) {
		t.Errorf("more than the lifetime before: %v", got)
	}
	for i := 0; i < 100; i++ {
		p := PickInWindow(start, start.Add(time.Hour), nil)
		if p.Before(start) || !p.Before(start.Add(time.Hour)) {
			t.Fatalf("%v outside the window", p)
		}
	}
	if Backoff(1) != time.Minute || Backoff(3) != 4*time.Minute || Backoff(30) != 6*time.Hour {
		t.Errorf("backoff: %v %v %v", Backoff(1), Backoff(3), Backoff(30))
	}
	if _, err := ParseRenewalInfo([]byte(`{"suggestedWindow":{"start":"2026-01-02T00:00:00Z","end":"2026-01-01T00:00:00Z"}}`)); err == nil {
		t.Error("a window ending before it starts")
	}
	ri, err := ParseRenewalInfo([]byte(`{"suggestedWindow":{"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"},"explanationURL":"https://ca.example.org/why"}`))
	if err != nil || ri.ExplanationURL == "" {
		t.Errorf("%+v %v", ri, err)
	}
}

func TestARICertID(t *testing.T) {
	// RFC 9773 section 4.1's example: keyIdentifier 69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4
	// and serial 00:87:65:43:21, giving aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE.
	c := &x509.Certificate{AuthorityKeyId: []byte{0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4}}
	c.SerialNumber = new(big.Int).SetBytes([]byte{0x87, 0x65, 0x43, 0x21})
	id, err := ARICertID(c)
	if err != nil || id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Errorf("%q %v", id, err)
	}
}

// The size and curve rules hold on every key form, not only PKCS#8.
func TestParseKeyWeakKeysRefusedInEveryForm(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakRSA := map[string][]byte{
		"pkcs1": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}),
	}
	if der, err := x509.MarshalPKCS8PrivateKey(rk); err == nil {
		weakRSA["pkcs8"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	for name, p := range weakRSA {
		if _, err := ParseKey(p, ""); err == nil {
			t.Errorf("1024-bit RSA %s accepted", name)
		}
	}
	ek, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), ""); err == nil {
		t.Error("P-224 SEC1 key accepted")
	}
	// Positive controls: the same forms with acceptable keys still parse.
	rk2, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk2)}), ""); err != nil {
		t.Errorf("2048-bit PKCS#1: %v", err)
	}
	ek2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der2, _ := x509.MarshalECPrivateKey(ek2)
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der2}), ""); err != nil {
		t.Errorf("P-256 SEC1: %v", err)
	}
}

// CERTS-FLAKE-1: a wrong passphrase decrypts to garbage, and about one in 256 of them ends in valid
// padding. The garbage then fails to parse, and the user was told the key was malformed. Every one of
// 2000 wrong passphrases must say the passphrase is wrong, for the legacy PEM and for PKCS#8. The
// right passphrase is the control that the same key opens.
func TestWrongPassphraseAlwaysSaysSo(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	//nolint:staticcheck // the legacy format is what is under test.
	blk, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", der, []byte("right"), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	legacy := pem.EncodeToMemory(blk)
	pkcs8, err := encryptKeyIter(key, "right", 1)
	if err != nil {
		t.Fatal(err)
	}
	for name, enc := range map[string][]byte{"legacy PEM": legacy, "PKCS#8": pkcs8} {
		if _, err := ParseKey(enc, "right"); err != nil {
			t.Fatalf("%s: the right passphrase gave %v", name, err)
		}
		for i := 0; i < 2000; i++ {
			if _, err := ParseKey(enc, "wrong "+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strconv.Itoa(i)); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("%s: wrong passphrase %d gave %v", name, i, err)
			}
		}
	}
}

// A bundle names its own iteration counts, once for each part, so an import's work is bounded in
// all: the iterations across the MAC and every part, the number of parts, and the request's context.
// Controls: a real bundle decodes with room to spare, and the same budget takes what it holds.
func TestPKCS12WorkIsBounded(t *testing.T) {
	// Deny: many parts each within the single cap, but over the total.
	b := &kdfBudget{ctx: context.Background(), left: maxKDFIterations}
	for i := 0; i < 5; i++ {
		if err := b.spend(maxKDFIterations / 10); err != nil {
			t.Fatalf("control: part %d of a total within the budget: %v", i, err)
		}
	}
	if err := b.spend(maxKDFIterations/2 + 1); err == nil {
		t.Error("parts past the total iteration budget were taken")
	}
	// Deny: too many parts, each cheap.
	b = &kdfBudget{ctx: context.Background(), left: maxKDFIterations}
	var err error
	n := 0
	for ; n < maxPKCS12Parts+5 && err == nil; n++ {
		err = b.spend(1)
	}
	if err == nil || n != maxPKCS12Parts+1 {
		t.Errorf("the part cap: refused at part %d (%v), want %d", n, err, maxPKCS12Parts+1)
	}
	// Deny: the request's context ending stops the work. Control: the same bundle with a live context.
	if _, _, err := DecodePKCS12Context(context.Background(), read(t, "modern.p12"), "test-only"); err != nil {
		t.Fatalf("control: a live context: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := DecodePKCS12Context(ctx, read(t, "modern.p12"), "test-only"); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("an ended context did not stop the decode: %v", err)
	}
	// A nil budget (a single encrypted key) spends nothing and refuses nothing.
	if err := (*kdfBudget)(nil).spend(maxKDFIterations); err != nil {
		t.Errorf("a nil budget: %v", err)
	}
}
