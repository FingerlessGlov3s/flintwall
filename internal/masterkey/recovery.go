package masterkey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// A recovery key is 20 random bytes, written as 32 base32 letters and digits in eight groups of
// four, such as ABCD-EFGH-... It's high entropy, so argon2id is there for form's sake as much as
// strength, with the parameters passwords use.
const recoveryBytes = 20

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// recoveryAD binds the wrapped key to its purpose.
const recoveryAD = "flintwall master key recovery v1"

func newRecoveryKey() (string, []byte, error) {
	raw := make([]byte, recoveryBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	s := recoveryEncoding.EncodeToString(raw)
	var groups []string
	for i := 0; i < len(s); i += 4 {
		groups = append(groups, s[i:i+4])
	}
	return strings.Join(groups, "-"), raw, nil
}

// parseRecoveryKey takes a recovery key however it was copied: any case, with or without dashes
// and spaces. Its error never repeats what was typed.
func parseRecoveryKey(text string) ([]byte, error) {
	s := strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == ' ' || r == '\t':
			return -1
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, text)
	raw, err := recoveryEncoding.DecodeString(s)
	if err != nil || len(raw) != recoveryBytes {
		return nil, &Refusal{Arg: "recovery-key", Msg: "that isn't a recovery key: it's 32 letters and digits, in groups of four"}
	}
	return raw, nil
}

func deriveRecovery(raw, salt []byte) []byte {
	return argon2.IDKey(raw, salt, 3, 64*1024, 4, chacha20poly1305.KeySize)
}

func wrap(key, raw []byte, now time.Time) (recoveryFile, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return recoveryFile{}, err
	}
	aead, err := chacha20poly1305.NewX(deriveRecovery(raw, salt))
	if err != nil {
		return recoveryFile{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return recoveryFile{}, err
	}
	// The id tells one recovery key from the next without saying anything about it: a hash of
	// the salt, which is public anyway.
	id := sha256.Sum256(salt)
	return recoveryFile{Version: 1, ID: hex.EncodeToString(id[:4]), Created: now.UTC(), Salt: salt, Nonce: nonce,
		Ciphertext: aead.Seal(nil, nonce, key, []byte(recoveryAD))}, nil
}

func unwrap(rf recoveryFile, raw []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(deriveRecovery(raw, rf.Salt))
	if err != nil {
		return nil, err
	}
	if len(rf.Nonce) != aead.NonceSize() {
		return nil, errors.New(RecoveryFileName + " is damaged")
	}
	key, err := aead.Open(nil, rf.Nonce, rf.Ciphertext, []byte(recoveryAD))
	if err != nil {
		return nil, &Refusal{Arg: "recovery-key", Msg: "that recovery key doesn't open " + RecoveryFileName + ": it may be an older one, retired when a new one was made"}
	}
	return key, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
