package login

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// PublicKey is a parsed OpenSSH public key line.
type PublicKey struct {
	Type        string // as written: ssh-ed25519, sk-ssh-ed25519@openssh.com...
	Blob        []byte
	Comment     string
	Bits        int
	Security    bool // a FIDO security key, sk-*
	Certificate bool
}

// Key types sshd(8) accepts. DSA is refused with its own message.
var keyTypes = map[string]struct {
	bits     int
	security bool
}{
	"ssh-ed25519":                        {256, false},
	"ecdsa-sha2-nistp256":                {256, false},
	"ecdsa-sha2-nistp384":                {384, false},
	"ecdsa-sha2-nistp521":                {521, false},
	"ssh-rsa":                            {0, false},
	"sk-ssh-ed25519@openssh.com":         {256, true},
	"sk-ecdsa-sha2-nistp256@openssh.com": {256, true},
}

// Certificate types, for a host certificate.
var certTypes = map[string]string{
	"ssh-ed25519-cert-v01@openssh.com":         "ssh-ed25519",
	"ecdsa-sha2-nistp256-cert-v01@openssh.com": "ecdsa-sha2-nistp256",
	"ecdsa-sha2-nistp384-cert-v01@openssh.com": "ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp521-cert-v01@openssh.com": "ecdsa-sha2-nistp521",
	"ssh-rsa-cert-v01@openssh.com":             "ssh-rsa",
}

// ParsePublicKey reads one line of authorized_keys form with no options: type, base64 and an
// optional comment. Errors never quote the key.
func ParsePublicKey(line string) (*PublicKey, error) {
	return parseKey(line, false)
}

// ParseCertificate reads an OpenSSH certificate line, such as a host certificate.
func ParseCertificate(line string) (*PublicKey, error) {
	return parseKey(line, true)
}

func parseKey(line string, cert bool) (*PublicKey, error) {
	line = strings.TrimSpace(line)
	if strings.ContainsAny(line, "\r\n") {
		return nil, errors.New("must be one line")
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, errors.New("must be a key type, then the key in base64, then an optional comment")
	}
	t := fields[0]
	if t == "ssh-dss" || t == "ssh-dss-cert-v01@openssh.com" {
		return nil, errors.New("DSA keys are no longer supported by OpenSSH: use ed25519")
	}
	var base string
	if cert {
		var ok bool
		if base, ok = certTypes[t]; !ok {
			return nil, errors.New("must be an OpenSSH certificate")
		}
	} else {
		if _, ok := certTypes[t]; ok {
			return nil, errors.New("is a certificate, not a public key")
		}
		if _, ok := keyTypes[t]; !ok {
			if strings.Contains(t, "=") || strings.Contains(t, ",") || strings.Contains(t, `"`) {
				return nil, errors.New("starts with options: set them as fields of this row instead")
			}
			return nil, errors.New("isn't a key type sshd accepts")
		}
		base = t
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, errors.New("the key isn't valid base64")
	}
	r := bytes.NewReader(blob)
	inner, err := readString(r)
	if err != nil || string(inner) != t {
		return nil, errors.New("the key's own type doesn't match its name")
	}
	k := &PublicKey{Type: t, Blob: blob, Comment: strings.Join(fields[2:], " "), Certificate: cert}
	info := keyTypes[base]
	k.Bits, k.Security = info.bits, info.security
	if cert {
		if _, err := readString(r); err != nil { // nonce
			return nil, errors.New("the certificate is cut short")
		}
	}
	if base == "ssh-rsa" {
		if _, err := readString(r); err != nil { // e
			return nil, errors.New("the RSA key is cut short")
		}
		n, err := readString(r)
		if err != nil {
			return nil, errors.New("the RSA key is cut short")
		}
		k.Bits = new(big.Int).SetBytes(n).BitLen()
	} else if base == "ssh-ed25519" || base == "sk-ssh-ed25519@openssh.com" {
		pk, err := readString(r)
		if err != nil || len(pk) != 32 {
			return nil, errors.New("the ed25519 key is the wrong length")
		}
	} else {
		curve, err := readString(r)
		if err != nil || !strings.HasSuffix(base, string(curve)) {
			return nil, errors.New("the ECDSA key names another curve")
		}
		if pt, err := readString(r); err != nil || len(pt) == 0 {
			return nil, errors.New("the ECDSA key is cut short")
		}
	}
	return k, nil
}

func readString(r *bytes.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if int64(n) > int64(r.Len()) {
		return nil, errors.New("short")
	}
	b := make([]byte, n)
	_, err := r.Read(b)
	return b, err
}

// Fingerprint is the SHA-256 fingerprint as ssh-keygen -l prints it.
func (k *PublicKey) Fingerprint() string {
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Line is the key as sshd reads it, with no comment.
func (k *PublicKey) Line() string { return k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob) }

// KindText is the key type for status, saying when it's a security key.
func (k *PublicKey) KindText() string {
	if k.Security {
		return k.Type + " (security key)"
	}
	return k.Type
}

// krlMagic starts an OpenSSH key revocation list.
var krlMagic = []byte("SSHKRL\n\x00")

// CheckRevokedKeys checks a revoked-keys value before sshd sees it, as an unreadable
// RevokedKeys file refuses every key login (A-130). It's either a KRL in base64, or public
// keys one per line. It returns the bytes for the file.
func CheckRevokedKeys(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("is empty: unset it instead")
	}
	if !strings.ContainsAny(text, " \n") {
		data, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, errors.New("must be a key revocation list in base64, or public keys one per line")
		}
		if !bytes.HasPrefix(data, krlMagic) || len(data) < len(krlMagic)+4+8+8+8+8 {
			return nil, errors.New("isn't an OpenSSH key revocation list")
		}
		return data, nil
	}
	var b strings.Builder
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := ParsePublicKey(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		b.WriteString(k.Line() + "\n")
	}
	if b.Len() == 0 {
		return nil, errors.New("holds no keys")
	}
	return []byte(b.String()), nil
}
