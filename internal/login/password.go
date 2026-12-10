// Package login is what logging in needs, apart from the core: the login cache the core
// writes after each commit that changes users (A-125), the checks the SSH helpers and the
// console's login program make against it, lockout, and argon2id password hashes. It
// imports nothing of the core's, so the helpers stay small and work with the core down.
package login

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

// The argon2id parameters, RFC 9106's second recommended option: t=3, p=4, m=64 MiB.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16
)

// maxArgonMemory (KiB) is the most a hash handed in may ask for, 256 MiB. Checking a login allocates
// that much, so a hash asking for gigabytes would be an out-of-memory on an appliance.
const maxArgonMemory = 256 * 1024

var b64 = base64.RawStdEncoding

// hashesMade counts the hashes HashPassword has made in this process. A test reads it to see that nothing
// hashes before it is asked to.
var hashesMade atomic.Int64

// verifiesMade counts the hashes VerifyPassword has made, for the same use.
var verifiesMade atomic.Int64

// VerifiesMade is the number of argon2id hashes VerifyPassword has made in this process.
func VerifiesMade() int64 { return verifiesMade.Load() }

// HashesMade is the number of hashes HashPassword has made in this process: a test reads it to see how many
// a request cost.
func HashesMade() int64 { return hashesMade.Load() }

// HashPassword returns an argon2id hash as a PHC string. The plaintext is never kept.
func HashPassword(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("a password can't be blank")
	}
	hashesMade.Add(1)
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey(plain, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return []byte(fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key))), nil
}

type phc struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

func parsePHC(s string) (phc, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return phc{}, errors.New("not an argon2id hash")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return phc{}, errors.New("unsupported argon2 version")
	}
	var p phc
	var threads uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &threads); err != nil {
		return phc{}, errors.New("bad argon2 parameters")
	}
	if p.memory == 0 || p.time == 0 || threads == 0 || threads > 255 || p.memory > maxArgonMemory || p.time > 100 {
		return phc{}, errors.New("argon2 parameters out of range")
	}
	p.threads = uint8(threads)
	var err error
	if p.salt, err = b64.DecodeString(parts[4]); err != nil || len(p.salt) < 8 {
		return phc{}, errors.New("bad argon2 salt")
	}
	if p.key, err = b64.DecodeString(parts[5]); err != nil || len(p.key) < 16 {
		return phc{}, errors.New("bad argon2 hash")
	}
	return p, nil
}

// VerifyPassword reports whether plain matches a PHC hash, in constant time for a given
// hash. A hash that doesn't parse matches nothing.
func VerifyPassword(hash, plain []byte) bool {
	p, err := parsePHC(string(hash))
	if err != nil || len(plain) == 0 {
		return false
	}
	verifiesMade.Add(1)
	got := argon2.IDKey(plain, p.salt, p.time, p.memory, p.threads, uint32(len(p.key)))
	return subtle.ConstantTimeCompare(got, p.key) == 1
}

// ValidHash reports whether s is an argon2id PHC hash this package can check, for a caller that is
// handed one rather than a password, such as the installer.
func ValidHash(s string) bool {
	_, err := parsePHC(s)
	return err == nil
}
