package pkg

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/update/sign"
)

// ProjectPublisher is the publisher only the project's key signs for. The three addons in this
// repo are published under it.
const ProjectPublisher = "flintwall"

// TrustedKey is one key and the publishers it may sign for (audit: "Name binding"). A key trusted
// for every publisher would let a user's own key sign a package called vpn-manager.
type TrustedKey struct {
	Key        sign.PublicKey
	Publishers []string
	// Project marks the image's own key, the only one that may sign for ProjectPublisher.
	Project bool
}

// MaySign reports whether the key may sign packages of publisher.
func (k TrustedKey) MaySign(publisher string) bool {
	if publisher == ProjectPublisher {
		return k.Project
	}
	return slices.Contains(k.Publishers, publisher)
}

// Trust is the box's trust store: the project's keys from the image, and the operator's from
// /system/addon/settings trusted-keys. A key is trusted until it's removed, with no expiry and no
// revocation list (A-335).
type Trust struct {
	Keys []TrustedKey
}

// Find returns the key with id, or nil.
func (t *Trust) Find(id sign.KeyID) *TrustedKey {
	if t == nil {
		return nil
	}
	for i := range t.Keys {
		if t.Keys[i].Key.ID == id {
			return &t.Keys[i]
		}
	}
	return nil
}

// FindAll returns every trusted key with id: ids are not unique, as their maker picks them.
func (t *Trust) FindAll(id sign.KeyID) []*TrustedKey {
	if t == nil {
		return nil
	}
	var out []*TrustedKey
	for i := range t.Keys {
		if t.Keys[i].Key.ID == id {
			out = append(out, &t.Keys[i])
		}
	}
	return out
}

// FindSigner returns the trusted key a signer is, of those that may sign for publisher: by its
// fingerprint where the record has one, else by id, for a record made before fingerprints were kept.
// Ids are not unique, and the same key may be trusted twice, as the image's project key and as an
// operator's key for another publisher (A-5120), so every key with the id is looked at and the
// first that may sign for publisher is the signer. Nil when none may.
func (t *Trust) FindSigner(s Signer, publisher string) *TrustedKey {
	id, err := sign.ParseKeyID(s.KeyID)
	if err != nil {
		return nil
	}
	for _, k := range t.FindAll(id) {
		if (s.KeyHash == "" || k.Key.Fingerprint() == s.KeyHash) && k.MaySign(publisher) {
			return k
		}
	}
	return nil
}

var publisherRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// ParseOperatorKey reads one trusted-keys entry: "<publisher>[,<publisher>...]:<minisign public
// key>". An operator key never signs for the project's publisher.
func ParseOperatorKey(s string) (TrustedKey, error) {
	pubs, key, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok {
		return TrustedKey{}, fmt.Errorf("%q is not <publisher>[,<publisher>]:<minisign public key>", short(s))
	}
	k, err := sign.ParsePublicKey(key)
	if err != nil {
		return TrustedKey{}, fmt.Errorf("the key is not a minisign public key (%v)", err)
	}
	tk := TrustedKey{Key: k}
	for _, p := range strings.Split(pubs, ",") {
		if !publisherRE.MatchString(p) {
			return TrustedKey{}, fmt.Errorf("%q is not a publisher name: lower case letters, digits and dashes, starting with a letter", p)
		}
		if p == ProjectPublisher {
			return TrustedKey{}, fmt.Errorf("only the image's own key signs for %s, so an operator key can't name it", ProjectPublisher)
		}
		tk.Publishers = append(tk.Publishers, p)
	}
	return tk, nil
}

func short(s string) string {
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}

// KeyState is what A-335 says for an installed addon against today's trust store.
type KeyState string

const (
	KeyTrusted  KeyState = "trusted"
	KeyRemoved  KeyState = "key-removed" // keeps running with a warning, and can't be upgraded
	KeyUnsigned KeyState = "unsigned"    // installed under allow-unsigned, with its permanent warning
)

// StateOf says where an installed addon's signer stands now.
func (t *Trust) StateOf(s Signer, publisher string) KeyState {
	if s.Unsigned {
		return KeyUnsigned
	}
	if t.FindSigner(s, publisher) != nil {
		return KeyTrusted
	}
	return KeyRemoved
}
