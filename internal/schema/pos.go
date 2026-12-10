package schema

import (
	"crypto/rand"
	"errors"
)

// Position keys order rows of an Ordered collection. A key is a string that sorts
// between its neighbours, so inserting a row changes only that row: two sessions
// inserting at once merge with no renumbering, and neither touches any other row.

const posDigits = "0123456789abcdefghijklmnopqrstuvwxyz"

func posDigit(k string, i int) int {
	if i >= len(k) {
		return 0
	}
	c := k[i]
	if c >= '0' && c <= '9' {
		return int(c - '0')
	}
	return int(c-'a') + 10
}

// ValidPos reports whether k could have been made by PosBetween. A key may not
// end in the lowest digit, since nothing would sort between it and its prefix.
func ValidPos(k string) bool {
	if k == "" || k[len(k)-1] == '0' {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

// PosBetween returns a key that sorts strictly between a and b. Either may be
// empty, meaning the start or end of the list. A random tail keeps two sessions
// choosing the same gap from choosing the same key, so their rows have a defined
// order without any tie-break mattering to the operator.
//
// A key is a body and that tail. A row placed next to a neighbour takes the neighbour's
// body counted on (or back) by one where that still sorts inside the gap, and failing
// that the neighbour's key with room to count after it, so rows added one after another
// at the end, at the start, after the row added before them or before one row keep keys
// of about the same length (A-2803). Splitting the gap in half each time, as the key is
// made when none of those fits, grew a key by a character every five or so rows added at
// the end: 2,400 characters at 10,000 rows.
func PosBetween(a, b string) (string, error) {
	if b != "" && a >= b {
		return "", errors.New("position keys out of order")
	}
	tail, err := posTail()
	if err != nil {
		return "", err
	}
	var bodies []string
	if up, ok := posStepUp(a); ok {
		bodies = append(bodies, up)
	}
	if down, ok := posStepDown(b); ok {
		bodies = append(bodies, down)
	}
	if a != "" {
		// a itself and then room to count up: above a, as a starts it.
		bodies = append(bodies, a+"1000")
	}
	if len(b) > posTailLen {
		// b's body, then the lowest digit and room to count down: below b, as b's tail never
		// starts with the lowest digit.
		bodies = append(bodies, b[:len(b)-posTailLen]+"0zzz")
	}
	for _, body := range bodies {
		if k := body + tail; k > a && (b == "" || k < b) {
			return k, nil
		}
	}
	return posMid(a, b) + tail, nil
}

// posTailLen is the length of a key's random tail.
const posTailLen = 4

func posTail() (string, error) {
	var tail [posTailLen]byte
	if _, err := rand.Read(tail[:]); err != nil {
		return "", err
	}
	for i, t := range tail {
		// 1 and up: a key must not end in the lowest digit.
		tail[i] = posDigits[1+int(t)%(len(posDigits)-1)]
	}
	return string(tail[:]), nil
}

// posStepUp is a's body counted on by one, the same length, so a key above a whatever the
// tails; false when there is no body or it is all the highest digit.
func posStepUp(a string) (string, bool) {
	if len(a) <= posTailLen {
		return "", false
	}
	body := []byte(a[:len(a)-posTailLen])
	for i := len(body) - 1; i >= 0; i-- {
		if d := posDigit(string(body), i); d < len(posDigits)-1 {
			body[i] = posDigits[d+1]
			return string(body), true
		}
		body[i] = posDigits[0]
	}
	return "", false
}

// posStepDown is b's body counted back by one, the same length, so a key below b whatever the
// tails; false when there is no body or it is all the lowest digit.
func posStepDown(b string) (string, bool) {
	if len(b) <= posTailLen {
		return "", false
	}
	body := []byte(b[:len(b)-posTailLen])
	for i := len(body) - 1; i >= 0; i-- {
		if d := posDigit(string(body), i); d > 0 {
			body[i] = posDigits[d-1]
			return string(body), true
		}
		body[i] = posDigits[len(posDigits)-1]
	}
	return "", false
}

// posMid is a body that, with any tail, sorts strictly between a and b: the gap split in half.
func posMid(a, b string) string {
	const base = len(posDigits)
	var out []byte
	for i := 0; ; i++ {
		lo := posDigit(a, i)
		hi := base
		if b != "" {
			hi = posDigit(b, i)
		}
		if hi-lo > 1 {
			out = append(out, posDigits[(lo+hi)/2])
			break
		}
		out = append(out, posDigits[lo])
		if lo < hi {
			// out is now below b for good, so b no longer limits later digits.
			b = ""
		}
	}
	return string(out)
}
