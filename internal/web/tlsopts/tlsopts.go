// Package tlsopts names the TLS suites and key exchange groups the web and API services take, so the
// schema checks the same names the listener applies. Go's own lists are the source: nothing here is
// a second table of what is secure.
package tlsopts

import (
	"crypto/tls"
	"slices"
	"strings"
)

// curves are the groups Go's server can offer, by the name Go gives the constant.
var curves = map[string]tls.CurveID{
	"CurveP256": tls.CurveP256, "CurveP384": tls.CurveP384, "CurveP521": tls.CurveP521, "X25519": tls.X25519,
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768, "SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
}

// CurveNames is the curve names a setting takes, sorted.
func CurveNames() []string {
	out := make([]string, 0, len(curves))
	for n := range curves {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// Curve is a curve by name.
func Curve(name string) (tls.CurveID, bool) {
	id, ok := curves[name]
	return id, ok
}

// PostQuantum says whether a curve name is a post-quantum hybrid.
func PostQuantum(name string) bool { return strings.Contains(name, "MLKEM") }

// Curves turns names into IDs; an unknown name is returned in bad.
func Curves(names []string) (ids []tls.CurveID, bad []string) {
	for _, n := range names {
		if id, ok := Curve(n); ok {
			ids = append(ids, id)
		} else {
			bad = append(bad, n)
		}
	}
	return
}

// Suite is a TLS 1.2 cipher suite by Go's name, and whether Go counts it insecure. A suite that
// only TLS 1.3 uses is not found, as the setting doesn't apply to it.
func Suite(name string) (id uint16, insecure, found bool) {
	for _, s := range tls.CipherSuites() {
		if s.Name == name && slices.Contains(s.SupportedVersions, tls.VersionTLS12) {
			return s.ID, false, true
		}
	}
	for _, s := range tls.InsecureCipherSuites() {
		if s.Name == name {
			return s.ID, true, true
		}
	}
	return 0, false, false
}

// SuiteNames is the secure TLS 1.2 suite names Go offers, sorted.
func SuiteNames() []string {
	var out []string
	for _, s := range tls.CipherSuites() {
		if slices.Contains(s.SupportedVersions, tls.VersionTLS12) {
			out = append(out, s.Name)
		}
	}
	slices.Sort(out)
	return out
}

// AEAD says whether a suite name is an authenticated-encryption one.
func AEAD(name string) bool {
	return strings.Contains(name, "_GCM_") || strings.Contains(name, "CHACHA20_POLY1305")
}

// Version is a tls-version setting's value as Go's constant.
func Version(v string) uint16 {
	if v == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}
