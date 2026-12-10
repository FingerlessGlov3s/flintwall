// Package totp is RFC 6238's time-based one-time password, with RFC 4226's truncation: HMAC-SHA-1,
// six digits and 30-second steps, which every authenticator app supports (A-311, A-502).
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// The fixed parameters.
const (
	Digits = 6
	Step   = 30 * time.Second
	// SecretBytes is 160 bits, the length RFC 4226 recommends for SHA-1.
	SecretBytes = 20
	// Window is how many steps either side of now are accepted, for a clock that's a little out.
	Window = 1
)

// Encoding is how a secret is written for typing into an app: base32 with no padding.
var Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret makes a random secret.
func NewSecret() ([]byte, error) {
	s := make([]byte, SecretBytes)
	_, err := rand.Read(s)
	return s, err
}

// Counter is the time step t falls in.
func Counter(t time.Time) int64 { return t.Unix() / int64(Step/time.Second) }

// HOTP is RFC 4226's value for a counter, with digits digits.
func HOTP(secret []byte, counter int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

// Code is the code for a time.
func Code(secret []byte, t time.Time) string { return HOTP(secret, Counter(t), Digits) }

// Match finds the step a code was made for, within Window of now, and only after last, the step
// of the last code accepted, so a code is used once and never one older than it (RFC 6238, 5.2).
// It checks every step in the window, whatever matches, so its time says nothing.
func Match(secret []byte, code string, now time.Time, last int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return 0, false
	}
	c := Counter(now)
	var found int64
	ok := 0
	for s := c - Window; s <= c+Window; s++ {
		eq := subtle.ConstantTimeCompare([]byte(HOTP(secret, s, Digits)), []byte(code))
		if eq == 1 && s > last && ok == 0 {
			found, ok = s, 1
		}
	}
	return found, ok == 1
}

// URI is the otpauth URI an app reads from a QR code, naming the box and the user.
func URI(secret []byte, issuer, account string) string {
	v := url.Values{}
	v.Set("secret", Encoding.EncodeToString(secret))
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", fmt.Sprint(Digits))
	v.Set("period", fmt.Sprint(int(Step/time.Second)))
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	return "otpauth://totp/" + label + "?" + v.Encode()
}
