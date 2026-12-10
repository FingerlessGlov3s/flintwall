package totp

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B's SHA-1 vectors, eight digits, with its 20-byte ASCII seed: an answer
// written down by someone else, not worked out here.
func TestRFC6238Vectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		code string
	}{
		{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"},
		{1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
	} {
		if got := HOTP(seed, Counter(time.Unix(v.unix, 0)), 8); got != v.code {
			t.Errorf("T=%d: %s, want %s", v.unix, got, v.code)
		}
	}
}

// RFC 4226 Appendix D's HOTP values, six digits.
func TestRFC4226Vectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := HOTP(seed, int64(i), 6); got != w {
			t.Errorf("count %d: %s, want %s", i, got, w)
		}
	}
}

func TestMatchWindowAndReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	c := Counter(now)
	for _, d := range []int64{-1, 0, 1} {
		code := HOTP(secret, c+d, Digits)
		step, ok := Match(secret, code, now, 0)
		if !ok || step != c+d {
			t.Errorf("a code %d steps off wasn't taken: %v %d", d, ok, step)
		}
		// The same code again, with its step recorded as used, is refused.
		if _, ok := Match(secret, code, now, step); ok {
			t.Errorf("a code %d steps off was taken twice", d)
		}
	}
	for _, d := range []int64{-3, -2, 2, 3} {
		if _, ok := Match(secret, HOTP(secret, c+d, Digits), now, 0); ok {
			t.Errorf("a code %d steps off was taken", d)
		}
	}
	// A code older than the last one used is refused too, though it's in the window.
	if _, ok := Match(secret, HOTP(secret, c-1, Digits), now, c); ok {
		t.Error("an older code than the last used was taken")
	}
	if _, ok := Match(secret, "12345", now, 0); ok {
		t.Error("five digits were taken")
	}
}

func TestURI(t *testing.T) {
	u, err := url.Parse(URI([]byte("12345678901234567890"), "fw1", "alice"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || !strings.HasSuffix(u.Path, "fw1:alice") ||
		q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("uri %s", u)
	}
}
