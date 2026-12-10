// Package replica is the HA pair's replicator: the shared tree replicated from the config primary
// to the secondary over mutual TLS 1.3 on the sync link, each box pinning the other's certificate
// by its SHA-256 fingerprint, with a heartbeat each second both ways that gives the role machine
// the peer's view (settings/ha.md, Config sync).
package replica

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Identity is this box's pair certificate: self-signed, ECDSA P-256, made once and kept on the
// state dataset. Nothing trusts it but the peer's pin.
type Identity struct {
	Cert        tls.Certificate
	Fingerprint string
	NotAfter    time.Time
}

// Fingerprint is a certificate's SHA-256, as the pin is written.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// KeyStore keeps the pair certificate's private key encrypted under the box's master key, as every
// other private key the core keeps is: the state dataset has only its reference, in pair.key-ref.
// A *store.Secrets of the replicator's own is one.
type KeyStore interface {
	Put(plain []byte) (string, error)
	Get(ref string) ([]byte, error)
	CollectGarbage(keep map[string]bool, youngest time.Duration) ([]string, error)
}

// The files of the current identity and of a renewal in progress: a certificate, and the reference
// to its key in the KeyStore. Before A-789 the key itself was in pair.key and pair.next.key, in the
// clear; LoadIdentity moves such a key into the store and removes the file.
const (
	certFile, keyRefFile, clearKeyFile             = "pair.crt", "pair.key-ref", "pair.key"
	nextCertFile, nextKeyRefFile, nextClearKeyFile = "pair.next.crt", "pair.next.key-ref", "pair.next.key"
)

// LoadIdentity reads the pair certificate from dir, making one if there's none.
func LoadIdentity(dir string, now time.Time, keys KeyStore) (*Identity, error) {
	if keys == nil {
		return nil, errors.New("the pair certificate needs a key store")
	}
	for _, f := range [][2]string{{clearKeyFile, keyRefFile}, {nextClearKeyFile, nextKeyRefFile}} {
		if err := moveClearKey(filepath.Join(dir, f[0]), filepath.Join(dir, f[1]), keys); err != nil {
			return nil, err
		}
	}
	certPath, refPath := filepath.Join(dir, certFile), filepath.Join(dir, keyRefFile)
	if _, err := os.Stat(certPath); errors.Is(err, fs.ErrNotExist) {
		if err := makeIdentity(certPath, refPath, now, keys); err != nil {
			return nil, err
		}
	}
	id, err := loadAt(certPath, refPath, keys)
	if err != nil {
		return nil, fmt.Errorf("the pair certificate: %w", err)
	}
	return id, nil
}

// moveClearKey puts a key kept in the clear by an older core into the store, and removes the file.
// The reference is written before the file goes, so a crash between leaves both, and the next start
// finishes the move.
func moveClearKey(clear, ref string, keys KeyStore) error {
	pemKey, err := os.ReadFile(clear)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	r, err := keys.Put(pemKey)
	if err != nil {
		return fmt.Errorf("the pair certificate's key can't be moved into the key store: %w", err)
	}
	if err := writeFileSync(ref, []byte(r+"\n"), 0o600); err != nil {
		return err
	}
	return os.Remove(clear)
}

// Renew makes a new pair certificate, kept beside the old as pair.next.*, for renew-pair-certificate.
func Renew(dir string, now time.Time, keys KeyStore) (*Identity, error) {
	certPath, refPath := filepath.Join(dir, nextCertFile), filepath.Join(dir, nextKeyRefFile)
	if err := makeIdentity(certPath, refPath, now, keys); err != nil {
		return nil, err
	}
	return loadAt(certPath, refPath, keys)
}

func makeIdentity(certPath, refPath string, now time.Time, keys KeyStore) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "flintwall-ha-pair"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * 365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	ref, err := keys.Put(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
	if err != nil {
		return fmt.Errorf("the pair certificate's key can't be kept: %w", err)
	}
	if err := writeFileSync(refPath, []byte(ref+"\n"), 0o600); err != nil {
		return err
	}
	return writeFileSync(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// writeFileSync writes a file and syncs it, so a rename or removal after it never finds it missing.
func writeFileSync(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// tlsConfig is mutual TLS 1.3 where the only trust is the pin: the peer's certificate's
// fingerprint must be one accept takes, and nothing else is checked, as there's no CA. The
// certificate offered is the current identity's at each handshake, so a renewed one is used from
// the next connection on.
func tlsConfig(id func() *Identity, accept func(fp string) error) *tls.Config {
	verify := func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("the peer sent no certificate")
		}
		return accept(Fingerprint(raw[0]))
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := id().Cert
			return &c, nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c := id().Cert
			return &c, nil
		},
		ClientAuth: tls.RequireAnyClientCert, InsecureSkipVerify: true, // the pin is the verification
		VerifyPeerCertificate: verify,
	}
}

// loadAt reads a certificate, and its key from the store by the reference beside it, as an identity.
func loadAt(certPath, refPath string, keys KeyStore) (*Identity, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	ref, err := os.ReadFile(refPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := keys.Get(strings.TrimSpace(string(ref)))
	if err != nil {
		return nil, fmt.Errorf("the pair certificate's key: %w", err)
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return nil, err
	}
	c.Leaf = leaf
	return &Identity{Cert: c, Fingerprint: Fingerprint(c.Certificate[0]), NotAfter: leaf.NotAfter}, nil
}
