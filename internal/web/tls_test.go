package web

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// serveTLS runs a listener whose handshake is the web process's, and returns the dial function.
func serveTLS(t *testing.T, network, addr string, store *CertStore, cfg func() *tls.Config) (dial func(*tls.Config) (*tls.Conn, error)) {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("no %s listener here: %v", network, err)
	}
	t.Cleanup(func() { l.Close() })
	tl := TLSListener(l, cfg)
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					tc.SetDeadline(time.Now().Add(5 * time.Second))
					tc.Handshake()
				}
			}()
		}
	}()
	return func(c *tls.Config) (*tls.Conn, error) {
		c.InsecureSkipVerify = true // the test inspects the certificate itself
		d := &net.Dialer{Timeout: 3 * time.Second}
		return tls.DialWithDialer(d, network, l.Addr().String(), c)
	}
}

// tls-version, the suite list and the key exchange groups are what the handshake enforces, on both
// families: a client below the minimum, or offering only an excluded suite, is refused, and the
// allowed ones are the controls.
func TestTLSOptionsAreEnforced(t *testing.T) {
	dir := t.TempDir()
	cert, key := testCert(t, dir, "fw.example.net", "127.0.0.1", "::1")
	store := &CertStore{}
	if err := store.Load(cert, key); err != nil {
		t.Fatal(err)
	}
	for _, fam := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(fam.network, func(t *testing.T) {
			cfg13, _ := NewTLSConfig(TLSOptions{Version: "1.3"}, store)
			cfg12, _ := NewTLSConfig(TLSOptions{Version: "1.2", Ciphers: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}, store)
			cur := cfg13
			dial := serveTLS(t, fam.network, fam.addr, store, func() *tls.Config { return cur })
			// 1.3 minimum: a 1.2-only client is refused, a 1.3 one and the default are served.
			if c, err := dial(&tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
				c.Close()
				t.Error("a TLS 1.2 client was served with tls-version=1.3")
			}
			for _, v := range []uint16{tls.VersionTLS13, 0} {
				c, err := dial(&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: v})
				if err != nil {
					t.Fatalf("max %x: %v", v, err)
				}
				if c.ConnectionState().Version != tls.VersionTLS13 {
					t.Errorf("negotiated %x", c.ConnectionState().Version)
				}
				c.Close()
			}
			// TLS 1.0 and 1.1 are never offered, whatever the setting.
			cur = cfg12
			if c, err := dial(&tls.Config{MaxVersion: tls.VersionTLS11}); err == nil {
				c.Close()
				t.Error("a TLS 1.1 client was served")
			}
			// 1.2 with one suite: a client offering only another is refused; offering it is served.
			if c, err := dial(&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}}); err == nil {
				c.Close()
				t.Error("an excluded suite was served")
			}
			c, err := dial(&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
			if err != nil {
				t.Fatalf("the allowed suite: %v", err)
			}
			if c.ConnectionState().CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 {
				t.Errorf("suite %x", c.ConnectionState().CipherSuite)
			}
			c.Close()
			// h2 is offered.
			c, err = dial(&tls.Config{NextProtos: []string{"h2", "http/1.1"}})
			if err != nil || c.ConnectionState().NegotiatedProtocol != "h2" {
				t.Errorf("h2 not negotiated: %v", err)
			}
			if c != nil {
				c.Close()
			}
		})
	}
	// A curve list: a client offering only a curve left out is refused.
	cfg, err := NewTLSConfig(TLSOptions{Version: "1.3", Curves: []string{"CurveP256"}}, store)
	if err != nil {
		t.Fatal(err)
	}
	dial := serveTLS(t, "tcp4", "127.0.0.1:0", store, func() *tls.Config { return cfg })
	if c, err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		c.Close()
		t.Error("a client offering only X25519 was served with CurveP256 only")
	}
	if c, err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}); err != nil {
		t.Errorf("P-256: %v", err)
	} else {
		c.Close()
	}
	// Bad names are refused building the config.
	if _, err := NewTLSConfig(TLSOptions{Ciphers: []string{"TLS_RSA_WITH_RC4_128_SHA"}}, store); err == nil {
		t.Error("an insecure suite was accepted")
	}
	if _, err := NewTLSConfig(TLSOptions{Curves: []string{"Curve25518"}}, store); err == nil {
		t.Error("an unknown curve was accepted")
	}
}

// With no usable certificate nothing is served: the handshake fails, never plain HTTP, never a
// certificate the process made. A certificate that arrives is served at once, same process, and an
// open connection is not disturbed by the swap; a pair whose key doesn't match is refused and the
// old one kept.
func TestCertificateServingAndSwap(t *testing.T) {
	dir := t.TempDir()
	store := &CertStore{}
	cfg, _ := NewTLSConfig(TLSOptions{Version: "1.2"}, store)
	dial := serveTLS(t, "tcp4", "127.0.0.1:0", store, func() *tls.Config { return cfg })
	if c, err := dial(&tls.Config{}); err == nil {
		c.Close()
		t.Fatal("served with no certificate")
	}
	if err := store.Load(filepath.Join(dir, "nope.pem"), filepath.Join(dir, "nope.key")); err == nil {
		t.Error("a missing file loaded")
	}
	cert1, key1 := testCert(t, dir, "one.example.net", "127.0.0.1")
	if err := store.Load(cert1, key1); err != nil {
		t.Fatal(err)
	}
	c1, err := dial(&tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	fp1 := store.Info().Fingerprint
	if got := c1.ConnectionState().PeerCertificates[0].DNSNames[0]; got != "one.example.net" {
		t.Errorf("served %q", got)
	}
	// A second pair arrives: new connections get it, the open one carries on.
	dir2 := t.TempDir()
	cert2, key2 := testCert(t, dir2, "two.example.net", "127.0.0.1")
	if err := store.Load(cert2, key2); err != nil {
		t.Fatal(err)
	}
	if store.Info().Fingerprint == fp1 {
		t.Error("the fingerprint did not change")
	}
	c2, err := dial(&tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got := c2.ConnectionState().PeerCertificates[0].DNSNames[0]; got != "two.example.net" {
		t.Errorf("after the swap served %q", got)
	}
	if _, err := c1.Write([]byte("x")); err != nil {
		t.Errorf("the open connection broke: %v", err)
	}
	c1.Close()
	c2.Close()
	// A key that doesn't match: refused, and the second certificate is still served.
	badKey, _ := os.ReadFile(key1)
	os.WriteFile(filepath.Join(dir2, "mismatch.key"), badKey, 0o600)
	if err := store.Load(cert2, filepath.Join(dir2, "mismatch.key")); err == nil {
		t.Error("a mismatched key loaded")
	}
	c3, err := dial(&tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got := c3.ConnectionState().PeerCertificates[0].DNSNames[0]; got != "two.example.net" {
		t.Errorf("after a bad load served %q, want the old pair kept", got)
	}
	c3.Close()
	if !errors.Is(ErrNoCertificate, ErrNoCertificate) {
		t.Fatal("unreachable")
	}
}
