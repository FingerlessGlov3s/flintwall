package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// State is the data bound into a requestState token.
type State struct {
	// Principal, Tool and ArgsDigest are filled in by the proto layer.
	Principal  string `json:"p"`
	Tool       string `json:"t"`
	ArgsDigest string `json:"a"`
	// Context is opaque, backend-defined data (for example a digest of the
	// change being confirmed). It comes back verified in InputState.State.
	Context string `json:"c,omitempty"`
	// Expires (unix milliseconds) and Nonce are set by Seal.
	Expires int64  `json:"e"`
	Nonce   string `json:"n"`
}

// Binding is what an opened State must match.
type Binding struct {
	Principal  string
	Tool       string
	ArgsDigest string
}

// Errors from Open.
var (
	ErrStateInvalid  = errors.New("requestState is not valid")
	ErrStateExpired  = errors.New("requestState has expired")
	ErrStateMismatch = errors.New("requestState does not match this request")
	ErrStateReplayed = errors.New("requestState was already used")
	ErrStateBusy     = errors.New("too many confirmations in flight")
)

// SignerOptions tunes a Signer. Zero values take the defaults.
type SignerOptions struct {
	// TTL is how long a sealed state stays valid (default 5 minutes).
	TTL time.Duration
	// Now is the clock (default time.Now); tests inject a fake.
	Now func() time.Time
	// MaxNonces bounds the used-nonce set (default 10000). When the set is
	// full of unexpired entries Open fails closed with ErrStateBusy.
	MaxNonces int
}

// Signer seals and opens requestState tokens: base64url(payload) "."
// base64url(HMAC-SHA256). A token is single use: Open remembers the nonce
// until the token's expiry.
type Signer struct {
	key  []byte
	ttl  time.Duration
	now  func() time.Time
	max  int
	mu   sync.Mutex
	used map[string]int64 // nonce -> expiry (unix ms)
}

// NewSigner builds a Signer from a 32-byte key supplied by the embedder.
func NewSigner(key []byte, o SignerOptions) (*Signer, error) {
	if len(key) != 32 {
		return nil, errors.New("proto: signer key must be 32 bytes")
	}
	s := &Signer{key: append([]byte(nil), key...), ttl: o.TTL, now: o.Now, max: o.MaxNonces, used: map[string]int64{}}
	if s.ttl <= 0 {
		s.ttl = 5 * time.Minute
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.max <= 0 {
		s.max = 10000
	}
	return s, nil
}

func (s *Signer) mac(payload string) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// Seal stamps st with a fresh expiry and nonce and returns the token.
func (s *Signer) Seal(st State) (string, error) {
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		return "", err
	}
	st.Nonce = base64.RawURLEncoding.EncodeToString(n[:])
	st.Expires = s.now().Add(s.ttl).UnixMilli()
	b, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	p := base64.RawURLEncoding.EncodeToString(b)
	return p + "." + base64.RawURLEncoding.EncodeToString(s.mac(p)), nil
}

// Open verifies the signature, expiry and binding, then consumes the nonce.
// A token that fails any check is not consumed, except that a replay is
// detected by the nonce set. On success the token can never be opened again.
func (s *Signer) Open(token string, want Binding) (State, error) {
	var st State
	p, sig, ok := strings.Cut(token, ".")
	if !ok {
		return st, ErrStateInvalid
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, s.mac(p)) {
		return st, ErrStateInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil || json.Unmarshal(raw, &st) != nil || st.Nonce == "" {
		return State{}, ErrStateInvalid
	}
	nowMs := s.now().UnixMilli()
	if nowMs >= st.Expires {
		return State{}, ErrStateExpired
	}
	if st.Principal != want.Principal || st.Tool != want.Tool || st.ArgsDigest != want.ArgsDigest {
		return State{}, ErrStateMismatch
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.used[st.Nonce]; dup {
		return State{}, ErrStateReplayed
	}
	if len(s.used) >= s.max {
		for n, e := range s.used {
			if nowMs >= e {
				delete(s.used, n)
			}
		}
		if len(s.used) >= s.max {
			return State{}, ErrStateBusy
		}
	}
	s.used[st.Nonce] = st.Expires
	return st, nil
}
