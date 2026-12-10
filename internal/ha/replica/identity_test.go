package replica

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

	"flintwall.org/flintwall/internal/store"
)

// testKeys is a key store under a master key file of its own, as a box's is under its master key.
func testKeys(t *testing.T) *store.Secrets {
	t.Helper()
	dir := t.TempDir()
	s, err := store.OpenSecrets(filepath.Join(dir, "keys"), store.KeyFile{Path: filepath.Join(dir, "master.key")}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// clearIn lists the files under dir that hold a private key in the clear.
func clearIn(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "PRIVATE KEY") {
				out = append(out, p)
			}
		}
		return nil
	})
	return out
}

// A-789: the pair certificate's private key is kept under the master key, never in the clear on the
// state dataset, made new, renewed, or moved from where an older core left it in the clear. The
// control: an older core's layout, written here, is seen by the same scan before the move.
func TestPairKeyIsNeverInTheClear(t *testing.T) {
	now := time.Now()
	dir, keys := t.TempDir(), testKeys(t)
	id, err := LoadIdentity(dir, now, keys)
	if err != nil {
		t.Fatal(err)
	}
	if got := clearIn(t, dir); len(got) != 0 {
		t.Errorf("a new pair key is in the clear: %v", got)
	}
	// It's the same identity read again, from the store.
	again, err := LoadIdentity(dir, now, keys)
	if err != nil || again.Fingerprint != id.Fingerprint {
		t.Fatalf("read again: %v, %s then %s", err, id.Fingerprint, again.Fingerprint)
	}
	// Another master key can't read it: it's encrypted, not just moved.
	if _, err := LoadIdentity(dir, now, testKeys(t)); err == nil {
		t.Error("the pair key read back under another master key")
	}
	// A renewal's key, too.
	next, err := Renew(dir, now, keys)
	if err != nil {
		t.Fatal(err)
	}
	if got := clearIn(t, dir); len(got) != 0 {
		t.Errorf("a renewed pair key is in the clear: %v", got)
	}
	if next.Fingerprint == id.Fingerprint {
		t.Error("the renewal is the same certificate")
	}

	// An older core's layout: pair.crt beside pair.key and pair.next.key, keys in the clear.
	old := t.TempDir()
	fps := map[string]string{}
	for _, n := range [][2]string{{"pair.crt", "pair.key"}, {"pair.next.crt", "pair.next.key"}} {
		fps[n[0]] = writeClearIdentity(t, filepath.Join(old, n[0]), filepath.Join(old, n[1]), now)
	}
	if got := clearIn(t, old); len(got) != 2 {
		t.Fatalf("the control: the scan sees %d clear keys of 2: %v", len(got), got)
	}
	moved, err := LoadIdentity(old, now, keys)
	if err != nil {
		t.Fatal(err)
	}
	if moved.Fingerprint != fps["pair.crt"] {
		t.Errorf("the moved identity isn't the old one: %s, want %s", moved.Fingerprint, fps["pair.crt"])
	}
	if nid, err := loadAt(filepath.Join(old, nextCertFile), filepath.Join(old, nextKeyRefFile), keys); err != nil || nid.Fingerprint != fps["pair.next.crt"] {
		t.Errorf("the renewal in progress wasn't moved: %v", err)
	}
	if got := clearIn(t, old); len(got) != 0 {
		t.Errorf("an older core's clear key is still there: %v", got)
	}
}

// writeClearIdentity writes a certificate and its key in the clear, as a core before A-789 did, and
// returns the certificate's fingerprint.
func writeClearIdentity(t *testing.T, certPath, keyPath string, now time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "flintwall-ha-pair"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return Fingerprint(der)
}
