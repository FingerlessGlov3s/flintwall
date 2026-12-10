package certs

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/des"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"strings"
	"testing"

	"golang.org/x/crypto/pkcs12"
)

// RFC 2268 section 5's test vectors: the cipher itself, against numbers that are not ours.
func TestRC2Vectors(t *testing.T) {
	for _, v := range []struct {
		key  string
		eff  int
		pt   string
		want string
	}{
		{"0000000000000000", 63, "0000000000000000", "ebb773f993278eff"},
		{"ffffffffffffffff", 64, "ffffffffffffffff", "278b27e42e2f0d49"},
		{"3000000000000000", 64, "1000000000000001", "30649edf9be7d2c2"},
		{"88", 64, "0000000000000000", "61a8a244adacccf0"},
		{"88bca90e90875a", 64, "0000000000000000", "6ccf4308974c267f"},
		{"88bca90e90875a7f0f79c384627bafb2", 64, "0000000000000000", "1a807d272bbe5db1"},
		{"88bca90e90875a7f0f79c384627bafb2", 128, "0000000000000000", "2269552ab0f85ca6"},
	} {
		k, _ := hex.DecodeString(v.key)
		pt, _ := hex.DecodeString(v.pt)
		b, err := newRC2(k, v.eff)
		if err != nil {
			t.Fatal(err)
		}
		ct := make([]byte, 8)
		b.Encrypt(ct, pt)
		if hex.EncodeToString(ct) != v.want {
			t.Errorf("key %s/%d: %x, want %s", v.key, v.eff, ct, v.want)
		}
		back := make([]byte, 8)
		b.Decrypt(back, ct)
		if !bytes.Equal(back, pt) {
			t.Errorf("key %s/%d: decrypts to %x", v.key, v.eff, back)
		}
	}
}

// der writes one DER element.
func der(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	out := []byte{tag}
	switch n := len(body); {
	case n < 128:
		out = append(out, byte(n))
	case n < 256:
		out = append(out, 0x81, byte(n))
	case n < 65536:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func mustDER(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pbeSeal encrypts under a PKCS#12 password scheme: 3DES, or RC2 of 40 or 128 bits.
func pbeSeal(t *testing.T, oid asn1.ObjectIdentifier, salt []byte, iter int, pw string, plain []byte) []byte {
	t.Helper()
	var blk cipher.Block
	var err error
	key := func(n int) []byte { return pkcs12KDF(sha1.New, 20, 64, salt, bmp(pw), iter, 1, n) }
	switch {
	case oid.Equal(oidPBEWithSHA3DES):
		blk, err = des.NewTripleDESCipher(key(24))
	case oid.Equal(oidPBEWithSHARC2):
		blk, err = newRC2(key(5), 40)
	default:
		blk, err = newRC2(key(16), 128)
	}
	if err != nil {
		t.Fatal(err)
	}
	iv := pkcs12KDF(sha1.New, 20, 64, salt, bmp(pw), iter, 2, 8)
	n := 8 - len(plain)%8
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(n)}, n)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, padded)
	return out
}

func pbeAlg(t *testing.T, oid asn1.ObjectIdentifier, salt []byte, iter int) []byte {
	t.Helper()
	return der(0x30, mustDER(t, oid), mustDER(t, pbeParams{Salt: salt, Iterations: iter}))
}

// shroudedBag is a shrouded key bag whose key is sealed under 3DES with iter iterations.
func shroudedBag(t *testing.T, pkcs8 []byte, iter int, pw string) []byte {
	t.Helper()
	salt := []byte("01234567")
	info := der(0x30, pbeAlg(t, oidPBEWithSHA3DES, salt, iter), der(0x04, pbeSeal(t, oidPBEWithSHA3DES, salt, iter, pw, pkcs8)))
	return der(0x30, mustDER(t, oidShroudedKeyBag), der(0xa0, info))
}

func certBagOf(t *testing.T, c *x509.Certificate) []byte {
	t.Helper()
	return der(0x30, mustDER(t, oidCertBag), der(0xa0, der(0x30, mustDER(t, oidX509Cert), der(0xa0, der(0x04, c.Raw)))))
}

// bundle is a PKCS#12 bundle with no MAC: an RC2 part holding the certificates, then a plain part
// holding the key bags it is given.
func bundle(t *testing.T, rc2 asn1.ObjectIdentifier, certs []*x509.Certificate, pw string, plainBags ...[]byte) []byte {
	t.Helper()
	var cbags [][]byte
	for _, c := range certs {
		cbags = append(cbags, certBagOf(t, c))
	}
	salt := []byte("76543210")
	enc := der(0x30, mustDER(t, int(0)), der(0x30, mustDER(t, oidData), pbeAlg(t, rc2, salt, 2048),
		der(0x80, pbeSeal(t, rc2, salt, 2048, pw, der(0x30, cbags...)))))
	ci1 := der(0x30, mustDER(t, oidEncryptedData), der(0xa0, enc))
	ci2 := der(0x30, mustDER(t, oidData), der(0xa0, der(0x04, der(0x30, plainBags...))))
	authSafe := der(0x30, ci1, ci2)
	// The MAC is over the authSafe's bytes, SHA-1 with 2048 iterations.
	msalt := []byte("mac-salt")
	h := hmac.New(sha1.New, pkcs12KDF(sha1.New, 20, 64, msalt, bmp(pw), 2048, 3, 20))
	h.Write(authSafe)
	mac := der(0x30, der(0x30, der(0x30, mustDER(t, oidSHA1), []byte{5, 0}), der(0x04, h.Sum(nil))), der(0x04, msalt), mustDER(t, 2048))
	return der(0x30, mustDER(t, int(3)), der(0x30, mustDER(t, oidData), der(0xa0, der(0x04, authSafe))), mac)
}

// A legacy bundle's RC2 part is opened by our reader, under the budget, and gives what the
// vendored reader gives for the same bytes (both 40 and 128 bit RC2 here; the vendored reader has the
// 40-bit one, so it is the oracle for that). Then the hostile shape: an RC2 part and more key bags than
// a bundle may have, or one bag naming more work than is left, is refused, as it is with no RC2.
func TestPKCS12RC2IsInTheBudget(t *testing.T) {
	key, chain, err := DecodePKCS12(read(t, "legacy.p12"), "test-only")
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	const pw = "test-only"
	for _, oid := range []asn1.ObjectIdentifier{oidPBEWithSHARC2, oidPBEWithSHARC2b} {
		data := bundle(t, oid, chain, pw, shroudedBag(t, pkcs8, 2048, pw))
		k, got, err := DecodePKCS12(data, pw)
		if err != nil || len(got) != len(chain) || !got[0].Equal(chain[0]) || !KeyMatches(got[0], k) {
			t.Fatalf("RC2 %v: %v", oid, err)
		}
		if _, _, err := DecodePKCS12(data, "wrong"); err == nil {
			t.Errorf("RC2 %v opened with the wrong passphrase", oid)
		}
		if oid.Equal(oidPBEWithSHARC2) {
			blocks, err := pkcs12.ToPEM(data, pw)
			if err != nil {
				t.Fatalf("the vendored reader on our bundle: %v", err)
			}
			n := 0
			for _, b := range blocks {
				if b.Type == "CERTIFICATE" {
					if !bytes.Equal(b.Bytes, chain[n].Raw) {
						t.Errorf("the vendored reader's certificate %d differs", n)
					}
					n++
				}
			}
			if n != len(chain) {
				t.Errorf("the vendored reader found %d certificates", n)
			}
		}
	}

	// Deny: seventy cheap key bags after an RC2 part.
	var bags [][]byte
	for i := 0; i < 70; i++ {
		bags = append(bags, shroudedBag(t, pkcs8, 1, pw))
	}
	_, _, err = DecodePKCS12Context(context.Background(), bundle(t, oidPBEWithSHARC2, chain, pw, bags...), pw)
	if err == nil || !strings.Contains(err.Error(), "too many encrypted parts") {
		t.Errorf("seventy key bags after an RC2 part: %v", err)
	}
	// Control: sixty is within the cap and reads.
	if _, _, err := DecodePKCS12Context(context.Background(), bundle(t, oidPBEWithSHARC2, chain, pw, bags[:60]...), pw); err != nil {
		t.Errorf("control, sixty key bags: %v", err)
	}
	// Deny: one bag naming 6 million iterations, which costs 12 million, is refused before any of it is done.
	big := der(0x30, mustDER(t, oidShroudedKeyBag), der(0xa0, der(0x30, pbeAlg(t, oidPBEWithSHA3DES, []byte("01234567"), 6_000_000), der(0x04, make([]byte, 16)))))
	_, _, err = DecodePKCS12Context(context.Background(), bundle(t, oidPBEWithSHARC2, chain, pw, big), pw)
	if err == nil || !strings.Contains(err.Error(), "more key-derivation work") {
		t.Errorf("a bag past the budget after an RC2 part: %v", err)
	}
	// Deny: a stopped context stops an RC2 bundle too.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := DecodePKCS12Context(ctx, bundle(t, oidPBEWithSHARC2, chain, pw, bags[:1]...), pw); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("an ended context with an RC2 bundle: %v", err)
	}
}
