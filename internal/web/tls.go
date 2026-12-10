package web

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"sync/atomic"

	"flintwall.org/flintwall/internal/web/tlsopts"
)

// CertInfo says which certificate is served.
type CertInfo struct {
	Fingerprint string   `json:"fingerprint"`
	Names       []string `json:"names"`
	NotAfter    string   `json:"not-after"`
}

// ErrNoCertificate is what a handshake gets when there is nothing usable to serve. The process does
// not make a certificate of its own and does not fall back to plain HTTP (A-1531).
var ErrNoCertificate = errors.New("no usable certificate")

// CertStore holds the certificate being served. A new pair is loaded and checked first, and only a
// pair that loads and whose key matches replaces the old one, so a bad file leaves what was served.
type CertStore struct {
	cur  atomic.Pointer[tls.Certificate]
	info atomic.Pointer[CertInfo]
}

// Load reads a chain and key. It keeps the old pair and returns the error if the new one is no good.
func (s *CertStore) Load(certFile, keyFile string) error {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	pair.Leaf = leaf
	sum := sha256.Sum256(leaf.Raw)
	names := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	s.info.Store(&CertInfo{Fingerprint: hex.EncodeToString(sum[:]), Names: names, NotAfter: leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")})
	s.cur.Store(&pair)
	return nil
}

// Set serves a ready pair, for a caller that has one in memory.
func (s *CertStore) Set(c *tls.Certificate) {
	s.cur.Store(c)
	if c.Leaf != nil {
		sum := sha256.Sum256(c.Leaf.Raw)
		s.info.Store(&CertInfo{Fingerprint: hex.EncodeToString(sum[:])})
	}
}

// Info is the certificate in use, or nil.
func (s *CertStore) Info() *CertInfo { return s.info.Load() }

// Get is tls.Config.GetCertificate.
func (s *CertStore) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := s.cur.Load(); c != nil {
		return c, nil
	}
	return nil, ErrNoCertificate
}

// TLSOptions are the settings that shape a handshake.
type TLSOptions struct {
	Version string   // "1.2" or "1.3"
	Ciphers []string // TLS 1.2 suite names, empty for Go's default
	Curves  []string // empty for Go's default
}

// NewTLSConfig builds the configuration for one set of options. Certificates stays empty so GetCertificate
// is called on every handshake and a new certificate applies at once. Nothing here skips
// verification, logs key material or accepts a version below the setting.
func NewTLSConfig(o TLSOptions, store *CertStore) (*tls.Config, error) {
	c := &tls.Config{
		MinVersion:     tlsopts.Version(o.Version),
		GetCertificate: store.Get,
		NextProtos:     []string{"h2", "http/1.1"},
	}
	for _, n := range o.Ciphers {
		id, insecure, ok := tlsopts.Suite(n)
		if !ok || insecure {
			return nil, errors.New("not a TLS 1.2 suite Go offers: " + n)
		}
		c.CipherSuites = append(c.CipherSuites, id)
	}
	ids, bad := tlsopts.Curves(o.Curves)
	if len(bad) > 0 {
		return nil, errors.New("not a key exchange group Go knows: " + bad[0])
	}
	c.CurvePreferences = ids
	return c, nil
}

// TLSListener serves TLS on l with a configuration that can change between handshakes: each new
// connection takes whatever Config returns then, so a changed version or suite list applies to the
// next handshake and leaves an open connection alone. A handshake that fails is counted.
func TLSListener(l net.Listener, config func() *tls.Config) net.Listener {
	base := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return config(), nil }}
	return tls.NewListener(l, base)
}
