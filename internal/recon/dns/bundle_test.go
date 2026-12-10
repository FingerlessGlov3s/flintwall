package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCertPEM(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A bundle is certificates, of a bounded size, in a regular file.
func TestReadBundle(t *testing.T) {
	d := t.TempDir()
	good := filepath.Join(d, "good.crt")
	os.WriteFile(good, testCertPEM(t), 0o600)
	if b, err := readBundle(good); err != nil || len(b) == 0 { // positive control
		t.Fatalf("a certificate file is read: %v", err)
	}
	link := filepath.Join(d, "link.crt")
	if err := os.Symlink(good, link); err == nil {
		if _, err := readBundle(link); err != nil {
			t.Errorf("a link to a bundle is followed: %v", err)
		}
	}
	key := filepath.Join(d, "key.pem")
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}), 0o600)
	if _, err := readBundle(key); err == nil || !strings.Contains(err.Error(), "certificates only") {
		t.Errorf("a key file is refused: %v", err)
	}
	text := filepath.Join(d, "text")
	os.WriteFile(text, []byte("root:x:0:0\n"), 0o600)
	if _, err := readBundle(text); err == nil {
		t.Error("a file with no certificate is refused")
	}
	big := filepath.Join(d, "big.crt")
	os.WriteFile(big, append(testCertPEM(t), make([]byte, maxBundleBytes)...), 0o600)
	if _, err := readBundle(big); err == nil {
		t.Error("a file over the limit is refused")
	}
	if _, err := readBundle(d); err == nil {
		t.Error("a directory is refused")
	}
	for _, dev := range []string{"/dev/zero", "/dev/null"} {
		if _, err := os.Stat(dev); err == nil {
			if _, err := readBundle(dev); err == nil {
				t.Errorf("%s is refused", dev)
			}
		}
	}
}

// Only the certificate blocks of a bundle are copied. Text before, between and after them
// (a password beside an inline certificate) is not, and a block's headers are not. Two certificates
// are the control: both are kept, in order.
func TestReadBundleCopiesCertificateBlocksOnly(t *testing.T) {
	d := t.TempDir()
	c1, c2 := testCertPEM(t), testCertPEM(t)
	mixed := []byte("secret=hunter2\n")
	mixed = append(mixed, c1...)
	mixed = append(mixed, "password: hunter3\n"...)
	mixed = append(mixed, c2...)
	mixed = append(mixed, "trailing token\n"...)
	p := filepath.Join(d, "mixed.pem")
	os.WriteFile(p, mixed, 0o600)
	got, err := readBundle(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "hunter") || strings.Contains(string(got), "token") || strings.Contains(string(got), "secret") {
		t.Errorf("text outside the blocks was copied:\n%s", got)
	}
	if string(got) != string(c1)+string(c2) {
		t.Errorf("the certificate blocks changed:\n%s", got)
	}
}
