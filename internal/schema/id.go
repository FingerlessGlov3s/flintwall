package schema

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// SingletonID is the row id of an object type that has exactly one row.
const SingletonID = "singleton"

const zeroID = "00000000000000000000000000"

var (
	idMu     sync.Mutex
	idLastMS int64
	idLast   [10]byte
)

// NewID returns a new ULID. IDs from one process sort in creation order, even
// within a millisecond, so listings stay stable.
func NewID() string {
	idMu.Lock()
	defer idMu.Unlock()
	ms := time.Now().UnixMilli()
	if ms <= idLastMS {
		// Same or earlier millisecond: keep the time and add one to the random
		// part, so order holds even if the clock steps back.
		ms = idLastMS
		for i := len(idLast) - 1; i >= 0; i-- {
			idLast[i]++
			if idLast[i] != 0 {
				break
			}
		}
	} else {
		idLastMS = ms
		if _, err := rand.Read(idLast[:]); err != nil {
			panic(err) // crypto/rand never fails on supported systems
		}
	}
	var b [16]byte
	binary.BigEndian.PutUint16(b[0:], uint16(ms>>32))
	binary.BigEndian.PutUint32(b[2:], uint32(ms))
	copy(b[6:], idLast[:])
	return encodeULID(b)
}

func encodeULID(b [16]byte) string {
	// 128 bits into 26 base-32 digits, most significant first. The first digit
	// holds only the top 3 bits, which is why a ULID starts with 0 to 7.
	var out [26]byte
	var acc uint32
	bits := uint(2) // 26*5 = 130: two zero bits of padding at the top
	n := 0
	for _, by := range b {
		acc = acc<<8 | uint32(by)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[n] = crockford[(acc>>bits)&31]
			n++
		}
	}
	return string(out[:])
}

// ValidID reports whether s has the form of a ULID.
func ValidID(s string) bool {
	if len(s) != 26 || s[0] > '7' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') || c == 'I' || c == 'L' || c == 'O' || c == 'U' {
			return false
		}
	}
	return true
}
