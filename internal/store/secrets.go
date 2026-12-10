package store

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"flintwall.org/flintwall/internal/schema"
)

// KeySource supplies the master key for the secret store: a key file, or one sealed to the
// TPM (D-14), which internal/masterkey keeps.
type KeySource interface {
	Key() ([]byte, error)
}

// ErrKeyLocked is what a KeySource answers while it can't give the key yet, as when the TPM
// won't unseal it on new hardware. The store opens locked and asks again on each use, so a
// recover unlocks every store at once with no restart (A-500).
var ErrKeyLocked = errors.New("the master key is locked")

// KeyFile keeps the master key in a root-only file, created on first use. This
// protects against leaked backups, exports and history, and not against a stolen
// disk, so it belongs on a dataset that's excluded from backups.
type KeyFile struct {
	Path string
	// Stores are the secret stores this key opens. A new key is made only if none of them holds a
	// secret.
	Stores []string
}

// HoldsSecrets returns the first of the secret store directories that has a secret in it, or "". A
// directory that doesn't exist holds none.
func HoldsSecrets(stores ...string) string {
	for _, dir := range stores {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				return dir
			}
		}
	}
	return ""
}

// GivenUpDir is where MoveSecretsAside puts what a new master key can no longer open, beside the stores.
const GivenUpDir = "given-up"

// MoveSecretsAside moves every secret file out of the stores to <root>/given-up/<time>/<store>/, for a
// master key that was started over: the files are kept for forensics and no longer count as secrets on
// disk, so the key is no longer taken for one that lost them and the "secrets" alarm names what the
// config still refers to instead (MASTERKEY-GIVEUP-1, A-1743). It returns the files moved, as
// <store>/<name>. Only regular .json files directly in a store move, as HoldsSecrets reads them.
func MoveSecretsAside(root string, stores []string, now time.Time) ([]string, error) {
	var moved []string
	stamp := now.UTC().Format("20060102T150405Z")
	for _, dir := range stores {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			return moved, fmt.Errorf("the secret store %s is not under %s", dir, root)
		}
		dest := filepath.Join(root, GivenUpDir, stamp, strings.ReplaceAll(filepath.ToSlash(rel), "/", "-"))
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			if err := os.MkdirAll(dest, 0o700); err != nil {
				return moved, err
			}
			if err := os.Rename(filepath.Join(dir, e.Name()), filepath.Join(dest, e.Name())); err != nil {
				return moved, err
			}
			moved = append(moved, filepath.ToSlash(rel)+"/"+e.Name())
		}
	}
	return moved, nil
}

// ErrKeyMissingWithSecrets says why no key is made: secrets exist, so the key is lost or its
// dataset isn't mounted, and a new key would make every secret unreadable for good.
func ErrKeyMissingWithSecrets(keyPath, store string) error {
	return fmt.Errorf("%w: there is no master key at %s, and %s holds secrets, so no new key is made: mount the dataset the key is on, or restore it. To start over with a new key and give those secrets up, run flintwalld --init-master-key", ErrKeyLocked, keyPath, store)
}

// Key reads the key, creating it if this is a new box.
func (k KeyFile) Key() ([]byte, error) {
	data, err := os.ReadFile(k.Path)
	if errors.Is(err, fs.ErrNotExist) {
		if s := HoldsSecrets(k.Stores...); s != "" {
			return nil, ErrKeyMissingWithSecrets(k.Path, s)
		}
		data = make([]byte, chacha20poly1305.KeySize)
		if _, err := rand.Read(data); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(k.Path), 0o700); err != nil {
			return nil, err
		}
		if err := WriteAtomic(k.Path, data, 0o600); err != nil {
			return nil, err
		}
		return data, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("master key %s: must be %d bytes", k.Path, chacha20poly1305.KeySize)
	}
	return data, nil
}

type secretFile struct {
	Format     int       `json:"format,omitempty"`
	ID         string    `json:"id"`
	Created    time.Time `json:"created"`
	Nonce      string    `json:"nonce"`
	Ciphertext string    `json:"ciphertext"`
}

// Secrets is the encrypted store. A secret is immutable: a new value gets a new
// reference, so a commit in history always finds the value it was made with.
//
// Lock order: mu is held while the store asks src for the key, so src.Key must never wait
// for anything that's held while this store's lock is wanted. With masterkey.Keeper as src, the
// order is Keeper.ops, then mu, then Keeper.mu: Recover checks a key against the store (taking
// mu) with only Keeper.ops held, and Keeper.Key takes only Keeper.mu.
type Secrets struct {
	mu   sync.Mutex
	dir  *Dir
	src  KeySource
	key  []byte // nil while the source is locked
	refs map[string]bool
	now  func() time.Time
	// retired is the retired set as it is on disk, once read (retired.go); nil until then.
	retired map[string]string
}

// OpenSecrets opens the store. A locked key source opens it locked: references are listed,
// and nothing can be read or written until the key is there.
func OpenSecrets(path string, key KeySource, now func() time.Time) (*Secrets, error) {
	d, err := OpenDir(path)
	if err != nil {
		return nil, err
	}
	k, err := key.Key()
	if err != nil && !errors.Is(err, ErrKeyLocked) {
		return nil, err
	}
	s := &Secrets{dir: d, src: key, key: k, refs: map[string]bool{}, now: now}
	names, err := d.List()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if id, ok := strings.CutSuffix(n, ".json"); ok && schema.ValidID(id) {
			s.refs[schema.SecretRefPrefix+id] = true
		}
	}
	return s, nil
}

// Put encrypts a value, and returns its new reference.
func (s *Secrets) Put(plain []byte) (string, error) {
	ref := schema.SecretRefPrefix + schema.NewID()
	return ref, s.PutAt(ref, plain)
}

// PutAt stores a value under a known reference. Restoring a backup uses this, so
// the config it brings still refers to the right values, and a reference already
// holding a different value is refused rather than overwritten.
func (s *Secrets) PutAt(ref string, plain []byte) error {
	if !schema.ValidSecretRef(ref) {
		return errors.New("secrets: bad reference")
	}
	id := strings.TrimPrefix(ref, schema.SecretRefPrefix)
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.keyLocked()
	if err != nil {
		return err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	// The id as associated data binds the ciphertext to its name, so swapping two
	// files on disk can't quietly swap two secrets.
	ct := aead.Seal(nil, nonce, plain, []byte(id))
	if s.refs[ref] {
		old, err := s.get(ref)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(old, plain) != 1 {
			return fmt.Errorf("secrets: %s already holds a different value", ref)
		}
		return nil
	}
	err = s.dir.Save(id+".json", secretFile{
		Format:     SecretFormat,
		ID:         id,
		Created:    s.now().UTC(),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	})
	if err != nil {
		return err
	}
	s.refs[ref] = true
	return nil
}

// Sealed is a secret's file as it is stored, still encrypted under the master key, for an older
// version's core of this box to adopt when the users and keys are carried over to it (keep-auth,
// A-1882). The value is never out of its seal.
func (s *Secrets) Sealed(ref string) (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.refs[ref] {
		return nil, fmt.Errorf("secrets: %s isn't in the store", ref)
	}
	var f secretFile
	found, err := s.dir.Load(strings.TrimPrefix(ref, schema.SecretRefPrefix)+".json", &f)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("secrets: %s has no file on disk", ref)
	}
	return json.Marshal(f)
}

// Adopt stores a sealed file from another store of this box (Sealed's) under its reference. It is
// checked first: its format is one this build reads, it names the reference it is given as, and it
// opens with this store's key, which is the box's. A reference already held with the same value is
// kept as it is; one with another value is refused. The file is written as it came, so the value is
// never written in the clear and its creation time is kept.
func (s *Secrets) Adopt(ref string, sealed []byte) error {
	if !schema.ValidSecretRef(ref) {
		return errors.New("secrets: bad reference")
	}
	id := strings.TrimPrefix(ref, schema.SecretRefPrefix)
	// The number first, so a newer file with keys this build lacks is called newer, not damaged.
	var num struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(sealed, &num); err != nil {
		return fmt.Errorf("secrets: %s: not a secret's file: %w", ref, err)
	}
	if err := CheckFormat("secret "+ref, num.Format, SecretFormat); err != nil {
		return err
	}
	var f secretFile
	dec := json.NewDecoder(bytes.NewReader(sealed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return fmt.Errorf("secrets: %s: not a secret's file: %w", ref, err)
	}
	if f.ID != id {
		return fmt.Errorf("secrets: the file given as %s is %s's", ref, f.ID)
	}
	nonce, err1 := base64.StdEncoding.DecodeString(f.Nonce)
	ct, err2 := base64.StdEncoding.DecodeString(f.Ciphertext)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("secrets: %s can't be decrypted", ref)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.keyLocked()
	if err != nil {
		return err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}
	if len(nonce) != aead.NonceSize() {
		return fmt.Errorf("secrets: %s can't be decrypted", ref)
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(id))
	if err != nil {
		return fmt.Errorf("secrets: %s can't be decrypted with this box's master key", ref)
	}
	if s.refs[ref] {
		old, err := s.get(ref)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(old, plain) != 1 {
			return fmt.Errorf("secrets: %s already holds a different value", ref)
		}
		return nil
	}
	f.Format = SecretFormat
	if err := s.dir.Save(id+".json", f); err != nil {
		return err
	}
	s.refs[ref] = true
	return nil
}

// Get decrypts a value. Only code applying a config to the kernel should ask.
func (s *Secrets) Get(ref string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.get(ref)
}

func (s *Secrets) get(ref string) ([]byte, error) {
	if !s.refs[ref] {
		return nil, fmt.Errorf("secrets: %s isn't in the store", ref)
	}
	id := strings.TrimPrefix(ref, schema.SecretRefPrefix)
	var f secretFile
	found, err := s.dir.Load(id+".json", &f)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("secrets: %s has no file on disk", ref)
	}
	if err := CheckFormat("secret "+ref, f.Format, SecretFormat); err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(f.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(f.Ciphertext)
	if err != nil {
		return nil, err
	}
	key, err := s.keyLocked()
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		// A damaged file must be an unreadable secret, not a panic in the cipher.
		return nil, fmt.Errorf("secrets: %s can't be decrypted", ref)
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(id))
	if err != nil {
		return nil, fmt.Errorf("secrets: %s can't be decrypted", ref)
	}
	return plain, nil
}

// keyLocked is the master key, asking the source again while it's locked. The caller holds mu,
// so the source's Key must not wait on anything that waits on mu (see the lock order on Secrets).
func (s *Secrets) keyLocked() ([]byte, error) {
	if s.key != nil {
		return s.key, nil
	}
	k, err := s.src.Key()
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	s.key = k
	return k, nil
}

// Locked reports whether the store is waiting for its key.
func (s *Secrets) Locked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.keyLocked()
	return err != nil
}

// Opens reports whether a key opens what's in the store, without using it: a recovered key is
// checked this way before anything is sealed with it. An empty store has nothing to disagree with.
// Every secret is tried, so a store the key opens in part is not reported as fine (A-1495).
func (s *Secrets) Opens(key []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	saved := s.key
	s.key = key
	defer func() { s.key = saved }()
	for ref := range s.refs {
		if _, err := s.get(ref); err != nil {
			return false
		}
	}
	return true
}

// Unreadable lists the references the key can't open, sorted. Nil while the key is locked, which
// CheckKey reports instead.
func (s *Secrets) Unreadable() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.keyLocked(); err != nil {
		return nil
	}
	var bad []string
	for ref := range s.refs {
		if _, err := s.get(ref); err != nil {
			bad = append(bad, ref)
		}
	}
	sort.Strings(bad)
	return bad
}

// CheckKey reports whether the master key opens what's in the store. An empty store
// has nothing to disagree with. It tries every secret: a damaged one is found here, not by the
// commit that first needs it.
func (s *Secrets) CheckKey() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.keyLocked(); err != nil {
		return err
	}
	bad := 0
	for ref := range s.refs {
		if _, err := s.get(ref); err != nil {
			bad++
		}
	}
	switch {
	case bad == 0:
		return nil
	case bad == len(s.refs):
		return errors.New("the master key can't open the secrets on disk: it may be missing or replaced, and they need entering again")
	}
	return fmt.Errorf("%d of the %d secrets on disk can't be opened: they may be damaged, and need entering again", bad, len(s.refs))
}

// Created is when a stored value was written, from its file, and false when there is no such secret.
// A value is immutable, so this is when it was last changed for whatever names it.
func (s *Secrets) Created(ref string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.refs[ref] {
		return time.Time{}, false
	}
	var f secretFile
	found, err := s.dir.Load(strings.TrimPrefix(ref, schema.SecretRefPrefix)+".json", &f)
	if err != nil || !found {
		return time.Time{}, false
	}
	return f.Created, true
}

// Has reports whether a reference exists.
func (s *Secrets) Has(ref string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refs[ref]
}

// Matches compares a value with what's stored, in constant time, so a form that
// re-sends an unchanged secret doesn't create a change (R-04).
func (s *Secrets) Matches(ref string, plain []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.get(ref)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(old, plain) == 1
}

// CollectGarbage removes secrets outside keep, unless they're newer than youngest:
// a reference that's just been made may not have reached a saved candidate yet.
// Removing only what no retained commit or candidate uses means a rollback can't
// end up missing a key.
func (s *Secrets) CollectGarbage(keep map[string]bool, youngest time.Duration) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed []string
	// A file that can't be read or removed is left where it is and reported at the end: it must not stop
	// the rest being collected, hour after hour.
	var failed []error
	for ref := range s.refs {
		if keep[ref] {
			continue
		}
		id := strings.TrimPrefix(ref, schema.SecretRefPrefix)
		var f secretFile
		if _, err := s.dir.Load(id+".json", &f); err != nil {
			failed = append(failed, err)
			continue
		}
		if s.now().Sub(f.Created) < youngest {
			continue
		}
		if err := s.dir.Remove(id + ".json"); err != nil {
			failed = append(failed, err)
			continue
		}
		delete(s.refs, ref)
		removed = append(removed, ref)
	}
	s.dropRetired(removed)
	return removed, errors.Join(failed...)
}

// PassKey is a key derived from a passphrase, for export bundles. Backups and
// exports never hold the master key: on restore, secrets are re-encrypted under the
// new box's key.
type PassKey struct {
	Salt string `json:"salt"`
	key  []byte
}

// NewPassKey derives a key for a new export. The parameters are the ones used for
// passwords in settings/system.md.
func NewPassKey(passphrase string) (*PassKey, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return &PassKey{Salt: base64.StdEncoding.EncodeToString(salt), key: derive(passphrase, salt)}, nil
}

// OpenPassKey derives the key for reading an export.
func OpenPassKey(passphrase, salt string) (*PassKey, error) {
	s, err := base64.StdEncoding.DecodeString(salt)
	if err != nil {
		return nil, errors.New("export: bad salt")
	}
	return &PassKey{Salt: salt, key: derive(passphrase, s)}, nil
}

func derive(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, chacha20poly1305.KeySize)
}

// AEAD is the key as an XChaCha20-Poly1305 cipher, for a caller that frames its own data under it
// with nonces of its own: the streamed backup file (A-2710).
func (k *PassKey) AEAD() (cipher.AEAD, error) { return chacha20poly1305.NewX(k.key) }

// Seal encrypts a value for an export, bound to its reference.
func (k *PassKey) Seal(ref string, plain []byte) (string, error) {
	aead, err := chacha20poly1305.NewX(k.key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(ref))), nil
}

// Open decrypts a value from an export. A wrong passphrase fails here.
func (k *PassKey) Open(ref, sealed string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, errors.New("export: bad ciphertext")
	}
	aead, err := chacha20poly1305.NewX(k.key)
	if err != nil {
		return nil, err
	}
	if len(data) < aead.NonceSize() {
		return nil, errors.New("export: bad ciphertext")
	}
	plain, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], []byte(ref))
	if err != nil {
		return nil, errors.New("export: wrong passphrase, or the file was changed")
	}
	return plain, nil
}
