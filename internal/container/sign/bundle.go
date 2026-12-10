package sign

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The Sigstore bundle form, cosign 3's default (M13-7): an OCI 1.1 artifact whose one layer is a
// bundle, found as a referrer of the image, or under the referrers tag sha256-<hex> on a registry
// without the referrers API. A key-based bundle holds a DSSE envelope whose payload is an in-toto
// statement naming the image's digest, signed over DSSE's pre-authentication encoding. It's checked
// offline against the registry's trusted keys, as the simple-signing form is, with no transparency
// log: the key, the digest, the statement's type and predicate. What the bundle says about a
// transparency log or a certificate isn't used, and a bundle with a message signature in place of an
// envelope is refused, as it names no image.
const (
	BundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	// bundleTypeV2 is the earlier version's, the same in everything checked here.
	bundleTypeV2 = "application/vnd.dev.sigstore.bundle+json;version=0.2"
	inTotoType   = "application/vnd.in-toto+json"
	// signPredicate is the predicate cosign sign writes into a bundle's statement.
	signPredicate = "https://sigstore.dev/cosign/sign/v1"
)

var statementTypes = []string{"https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1"}

// IsBundle says whether a media type is a Sigstore bundle's.
func IsBundle(mt string) bool { return mt == BundleType || mt == bundleTypeV2 }

// ReferrersTag is the tag a registry without the referrers API keeps a digest's referrers under: an
// index, sha256-<hex>, with no .sig.
func ReferrersTag(digest string) string { return strings.Replace(digest, ":", "-", 1) }

type bundleDoc struct {
	MediaType        string          `json:"mediaType"`
	DSSE             *envelope       `json:"dsseEnvelope"`
	MessageSignature json.RawMessage `json:"messageSignature"`
}

type envelope struct {
	Payload     string `json:"payload"`
	PayloadType string `json:"payloadType"`
	Signatures  []struct {
		Sig string `json:"sig"`
	} `json:"signatures"`
}

type statement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string `json:"predicateType"`
}

// pae is DSSE's pre-authentication encoding, what a DSSE signature is made over.
func pae(payloadType string, body []byte) []byte {
	return []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(body)) + " " + string(body))
}

func checkBundle(b []byte, keys []Key, sub Subject) (Key, error) {
	if len(b) > MaxPayload {
		return Key{}, errors.New("a bundle too big to be a signature")
	}
	var doc bundleDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return Key{}, fmt.Errorf("a bundle that isn't JSON: %w", err)
	}
	if !IsBundle(doc.MediaType) {
		return Key{}, fmt.Errorf("a bundle of type %q", doc.MediaType)
	}
	if doc.DSSE == nil {
		if doc.MessageSignature != nil {
			return Key{}, errors.New("a bundle with a message signature, which names no image: only a DSSE envelope is verified")
		}
		return Key{}, errors.New("a bundle with no DSSE envelope")
	}
	env := doc.DSSE
	if env.PayloadType != inTotoType {
		return Key{}, fmt.Errorf("a bundle whose envelope holds %q, not an in-toto statement", env.PayloadType)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return Key{}, errors.New("a bundle whose payload isn't base64")
	}
	msg := pae(env.PayloadType, body)
	var k Key
	err = errors.New("a bundle with no signature")
	for _, s := range env.Signatures {
		sig, derr := base64.StdEncoding.DecodeString(s.Sig)
		if derr != nil || len(sig) == 0 {
			err = errors.New("a signature that isn't base64")
			continue
		}
		if k, err = byKey(msg, sig, keys); err == nil {
			break
		}
	}
	if err != nil {
		return Key{}, err
	}
	return k, checkStatement(body, sub)
}

// checkStatement: an in-toto statement of cosign's signing predicate, with a subject naming one of the
// subject's digests. cosign 3 names no repository in it, so A-686's check of the repository is made
// only when a subject has a name.
func checkStatement(body []byte, sub Subject) error {
	var st statement
	if err := json.Unmarshal(body, &st); err != nil {
		return fmt.Errorf("a signed statement that isn't JSON: %w", err)
	}
	if !slices.Contains(statementTypes, st.Type) {
		return fmt.Errorf("a signed statement of type %q", st.Type)
	}
	if st.PredicateType != signPredicate {
		return fmt.Errorf("a signed statement of predicate %q, not an image signature", st.PredicateType)
	}
	var found []string
	for _, s := range st.Subject {
		h := strings.ToLower(s.Digest["sha256"])
		if len(h) != 64 {
			continue
		}
		if _, err := hex.DecodeString(h); err != nil {
			continue
		}
		d := "sha256:" + h
		found = append(found, d)
		if !slices.Contains(sub.Digests, d) {
			continue
		}
		if s.Name != "" && repoOf(s.Name) != repoOf(sub.Repository) {
			return fmt.Errorf("a good signature for repository %q, not %q", s.Name, sub.Repository)
		}
		return nil
	}
	if len(found) == 0 {
		return errors.New("a signed statement that names no sha256 digest")
	}
	return fmt.Errorf("a good signature for %s, which isn't this image", strings.Join(found, ", "))
}
