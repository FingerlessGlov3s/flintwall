package certs

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"
)

// ARICertID is a certificate's identifier for ACME renewal information (RFC 9773, section 4.1):
// the base64url of its authority key identifier, a dot, and the base64url of its serial number's
// DER bytes, with no padding.
func ARICertID(c *x509.Certificate) (string, error) {
	if len(c.AuthorityKeyId) == 0 {
		return "", errors.New("the certificate has no authority key identifier, so renewal information can't name it")
	}
	sn := c.SerialNumber.Bytes()
	// DER is two's complement: a leading byte with the top bit set needs a zero in front.
	if len(sn) == 0 || sn[0]&0x80 != 0 {
		sn = append([]byte{0}, sn...)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(c.AuthorityKeyId) + "." + enc.EncodeToString(sn), nil
}

// RenewalInfo is a CA's answer (RFC 9773, section 4.2).
type RenewalInfo struct {
	SuggestedWindow struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	} `json:"suggestedWindow"`
	ExplanationURL string `json:"explanationURL,omitempty"`
}

// ParseRenewalInfo reads and checks one: a window whose end isn't after its start is refused, as
// the RFC says to treat it as if there were none.
func ParseRenewalInfo(data []byte) (RenewalInfo, error) {
	var ri RenewalInfo
	if err := json.Unmarshal(data, &ri); err != nil {
		return ri, fmt.Errorf("renewal information that can't be read: %w", err)
	}
	if ri.SuggestedWindow.Start.IsZero() || !ri.SuggestedWindow.End.After(ri.SuggestedWindow.Start) {
		return ri, errors.New("renewal information with no usable window")
	}
	return ri, nil
}

// PickInWindow chooses when to renew in a window: a time uniformly at random within it, as the
// RFC asks, so a CA's clients don't all come at once.
func PickInWindow(start, end time.Time, r *rand.Rand) time.Time {
	span := end.Sub(start)
	if span <= 0 {
		return start
	}
	var n int64
	if r != nil {
		n = r.Int64N(int64(span))
	} else {
		n = rand.Int64N(int64(span))
	}
	return start.Add(time.Duration(n))
}

// FallbackRenewal is when to renew with no renewal information: renewBefore ahead of the end, or
// with none, once two thirds of the lifetime have gone, or half of one shorter than ten days.
func FallbackRenewal(notBefore, notAfter time.Time, renewBefore time.Duration) time.Time {
	life := notAfter.Sub(notBefore)
	if renewBefore > 0 {
		if renewBefore >= life {
			return notBefore.Add(life / 2)
		}
		return notAfter.Add(-renewBefore)
	}
	if life < 10*24*time.Hour {
		return notBefore.Add(life / 2)
	}
	return notBefore.Add(life * 2 / 3)
}

// Backoff is the wait after the nth failure in a row: a minute, doubling, up to six hours.
func Backoff(n int) time.Duration {
	d := time.Minute
	for i := 1; i < n && d < 6*time.Hour; i++ {
		d *= 2
	}
	return min(d, 6*time.Hour)
}
