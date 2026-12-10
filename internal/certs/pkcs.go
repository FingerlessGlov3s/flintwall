package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"unicode/utf16"
)

// PKCS#5 and PKCS#12, enough to read what OpenSSL 3 and common desktop tools write, and to write an
// encrypted PKCS#8 key for an export. Go's standard library has neither, and x/crypto's pkcs12 only
// reads the legacy algorithms, while OpenSSL 3 writes PBES2 with AES by default. So PBES2 is here,
// and so is RC2, so that a legacy bundle is read under the same bounds as any other.

var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA1       = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAES128CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidDESEDE3CBC     = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidPBEWithSHA3DES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidPBEWithSHARC2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}
	oidPBEWithSHARC2b = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 5}
	oidData           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidKeyBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedKeyBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Cert       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidSHA1           = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidPBMAC1         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}
)

type algorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type encryptedPrivateKeyInfo struct {
	Algorithm algorithm
	Data      []byte
}

type pbes2Params struct {
	KDF        algorithm
	Encryption algorithm
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int       `asn1:"optional"`
	PRF        algorithm `asn1:"optional"`
}

type pbeParams struct {
	Salt       []byte
	Iterations int
}

func prfHash(oid asn1.ObjectIdentifier) (func() hash.Hash, error) {
	switch {
	case len(oid) == 0, oid.Equal(oidHMACSHA1):
		return sha1.New, nil
	case oid.Equal(oidHMACSHA256):
		return sha256.New, nil
	case oid.Equal(oidHMACSHA384):
		return sha512.New384, nil
	case oid.Equal(oidHMACSHA512):
		return sha512.New, nil
	}
	return nil, fmt.Errorf("a PBKDF2 PRF this can't read (%v)", oid)
}

// decrypt opens a value encrypted under a password-based scheme. utf8 is the password as PBES2
// takes it, and bmp as PKCS#12's own schemes do.
func decrypt(alg algorithm, data []byte, password []byte, bud *kdfBudget) ([]byte, error) {
	switch {
	case alg.Algorithm.Equal(oidPBES2):
		var p pbes2Params
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &p); err != nil {
			return nil, fmt.Errorf("PBES2 parameters: %w", err)
		}
		if !p.KDF.Algorithm.Equal(oidPBKDF2) {
			return nil, fmt.Errorf("a PBES2 key derivation this can't read (%v)", p.KDF.Algorithm)
		}
		var kp pbkdf2Params
		if _, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &kp); err != nil {
			return nil, fmt.Errorf("PBKDF2 parameters: %w", err)
		}
		h, err := prfHash(kp.PRF.Algorithm)
		if err != nil {
			return nil, err
		}
		var iv []byte
		if _, err := asn1.Unmarshal(p.Encryption.Parameters.FullBytes, &iv); err != nil {
			return nil, fmt.Errorf("the cipher's IV: %w", err)
		}
		var keyLen int
		var block func([]byte) (cipher.Block, error)
		switch {
		case p.Encryption.Algorithm.Equal(oidAES128CBC):
			keyLen, block = 16, aes.NewCipher
		case p.Encryption.Algorithm.Equal(oidAES192CBC):
			keyLen, block = 24, aes.NewCipher
		case p.Encryption.Algorithm.Equal(oidAES256CBC):
			keyLen, block = 32, aes.NewCipher
		case p.Encryption.Algorithm.Equal(oidDESEDE3CBC):
			keyLen, block = 24, des.NewTripleDESCipher
		default:
			return nil, fmt.Errorf("a PBES2 cipher this can't read (%v)", p.Encryption.Algorithm)
		}
		if kp.Iterations < 1 || kp.Iterations > maxKDFIterations {
			return nil, errors.New("a PBKDF2 iteration count out of range")
		}
		if err := bud.spend(kp.Iterations); err != nil {
			return nil, err
		}
		key, err := pbkdf2.Key(h, string(password), kp.Salt, kp.Iterations, keyLen)
		if err != nil {
			return nil, err
		}
		b, err := block(key)
		if err != nil {
			return nil, err
		}
		return cbcOpen(b, iv, data)
	case alg.Algorithm.Equal(oidPBEWithSHA3DES):
		var p pbeParams
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &p); err != nil {
			return nil, err
		}
		if p.Iterations < 1 || p.Iterations > maxKDFIterations {
			return nil, errors.New("an iteration count out of range")
		}
		if err := bud.spend(2 * p.Iterations); err != nil { // the key and the IV are each derived
			return nil, err
		}
		pw := bmp(string(password))
		key := pkcs12KDF(sha1.New, 20, 64, p.Salt, pw, p.Iterations, 1, 24)
		iv := pkcs12KDF(sha1.New, 20, 64, p.Salt, pw, p.Iterations, 2, 8)
		b, err := des.NewTripleDESCipher(key)
		if err != nil {
			return nil, err
		}
		return cbcOpen(b, iv, data)
	case alg.Algorithm.Equal(oidPBEWithSHARC2), alg.Algorithm.Equal(oidPBEWithSHARC2b):
		// RC2 of 40 or 128 bits, in the same budget as everything else.
		keyLen := 5
		if alg.Algorithm.Equal(oidPBEWithSHARC2b) {
			keyLen = 16
		}
		var p pbeParams
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &p); err != nil {
			return nil, err
		}
		if p.Iterations < 1 || p.Iterations > maxKDFIterations {
			return nil, errors.New("an iteration count out of range")
		}
		if err := bud.spend(2 * p.Iterations); err != nil {
			return nil, err
		}
		pw := bmp(string(password))
		key := pkcs12KDF(sha1.New, 20, 64, p.Salt, pw, p.Iterations, 1, keyLen)
		iv := pkcs12KDF(sha1.New, 20, 64, p.Salt, pw, p.Iterations, 2, 8)
		b, err := newRC2(key, keyLen*8)
		if err != nil {
			return nil, err
		}
		return cbcOpen(b, iv, data)
	}
	return nil, fmt.Errorf("an encryption scheme this can't read (%v)", alg.Algorithm)
}

func cbcOpen(b cipher.Block, iv, data []byte) ([]byte, error) {
	if len(iv) != b.BlockSize() || len(data) == 0 || len(data)%b.BlockSize() != 0 {
		return nil, ErrPassphrase
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, data)
	n := int(out[len(out)-1])
	if n == 0 || n > b.BlockSize() || n > len(out) {
		return nil, ErrPassphrase
	}
	for _, c := range out[len(out)-n:] {
		if int(c) != n {
			return nil, ErrPassphrase
		}
	}
	return out[:len(out)-n], nil
}

// bmp is a password as PKCS#12 hashes it: UTF-16 big-endian with two zero bytes at the end.
func bmp(s string) []byte {
	var out []byte
	for _, r := range utf16.Encode([]rune(s)) {
		out = append(out, byte(r>>8), byte(r))
	}
	return append(out, 0, 0)
}

// pkcs12KDF is RFC 7292 appendix B.2: id 1 for a key, 2 for an IV, 3 for a MAC key.
func pkcs12KDF(h func() hash.Hash, u, v int, salt, password []byte, iter int, id byte, size int) []byte {
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		n := v * ((len(b) + v - 1) / v)
		out := make([]byte, n)
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	D := bytes.Repeat([]byte{id}, v)
	I := append(fill(salt), fill(password)...)
	var out []byte
	for len(out) < size {
		hh := h()
		hh.Write(D)
		hh.Write(I)
		A := hh.Sum(nil)
		for i := 1; i < iter; i++ {
			hh = h()
			hh.Write(A)
			A = hh.Sum(nil)
		}
		out = append(out, A...)
		B := fill(A)
		for j := 0; j < len(I); j += v {
			// I_j = (I_j + B + 1) mod 2^(8v)
			carry := 1
			for k := v - 1; k >= 0; k-- {
				s := int(I[j+k]) + int(B[k]) + carry
				I[j+k] = byte(s)
				carry = s >> 8
			}
		}
	}
	return out[:size]
}

func decryptPKCS8(der, password []byte, bud *kdfBudget) ([]byte, error) {
	var e encryptedPrivateKeyInfo
	if _, err := asn1.Unmarshal(der, &e); err != nil {
		return nil, fmt.Errorf("an encrypted key that can't be read: %w", err)
	}
	return decrypt(e.Algorithm, e.Data, password, bud)
}

// EncryptKey writes a key as an encrypted PKCS#8 PEM: PBES2, PBKDF2 with HMAC-SHA-256 and 600,000
// iterations, and AES-256-CBC, which OpenSSL 3 and every current tool reads.
func EncryptKey(key crypto.Signer, passphrase string) ([]byte, error) {
	return encryptKeyIter(key, passphrase, 600_000)
}

// encryptKeyIter is EncryptKey with the iteration count given, so a test that opens a key thousands of
// times can use a small one.
func encryptKeyIter(key crypto.Signer, passphrase string, iter int) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("a passphrase is needed")
	}
	plain, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	salt, iv := make([]byte, 16), make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	k, err := pbkdf2.Key(sha256.New, passphrase, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	b, _ := aes.NewCipher(k)
	n := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(plain, bytes.Repeat([]byte{byte(n)}, n)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(ct, padded)
	prf, _ := asn1.Marshal(algorithm{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue})
	var prfAlg algorithm
	asn1.Unmarshal(prf, &prfAlg)
	kdfParams, err := asn1.Marshal(pbkdf2Params{Salt: salt, Iterations: iter, KeyLength: 32, PRF: prfAlg})
	if err != nil {
		return nil, err
	}
	ivDER, _ := asn1.Marshal(iv)
	params, err := asn1.Marshal(pbes2Params{KDF: algorithm{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdfParams}},
		Encryption: algorithm{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}}})
	if err != nil {
		return nil, err
	}
	der, err := asn1.Marshal(encryptedPrivateKeyInfo{Algorithm: algorithm{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}}, Data: ct})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der}), nil
}

type pfx struct {
	Version  int
	AuthSafe contentInfo
	MacData  macData `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type encryptedData struct {
	Version int
	Info    encryptedContentInfo
}

type encryptedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Algorithm   algorithm
	Content     []byte `asn1:"tag:0,optional"`
}

type macData struct {
	Mac        digestInfo
	Salt       []byte
	Iterations int `asn1:"optional,default:1"`
}

type digestInfo struct {
	Algorithm algorithm
	Digest    []byte
}

type safeBag struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"tag:0,explicit"`
	Attrs asn1.RawValue `asn1:"optional,set"`
}

type certBag struct {
	ID   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

// DecodePKCS12 reads a PKCS#12 bundle: its private key, and its certificates in chain order. The
// MAC is checked first, so a wrong passphrase says so rather than failing later.
func DecodePKCS12(data []byte, passphrase string) (crypto.Signer, []*x509.Certificate, error) {
	return DecodePKCS12Context(context.Background(), data, passphrase)
}

// DecodePKCS12Context is DecodePKCS12 with its work bounded: the bundle names its own iteration
// counts, once for each encrypted part, so the total across the MAC and every part is held to
// maxKDFIterations, the number of parts to maxPKCS12Parts, and the work stops when ctx ends.
func DecodePKCS12Context(ctx context.Context, data []byte, passphrase string) (crypto.Signer, []*x509.Certificate, error) {
	bud := &kdfBudget{ctx: ctx, left: maxKDFIterations}
	var p pfx
	if rest, err := asn1.Unmarshal(data, &p); err != nil || len(rest) > 0 {
		return nil, nil, errors.New("not a PKCS#12 bundle")
	}
	if p.Version != 3 || !p.AuthSafe.ContentType.Equal(oidData) {
		return nil, nil, errors.New("a PKCS#12 bundle of a kind this can't read")
	}
	var authSafe []byte
	if _, err := asn1.Unmarshal(p.AuthSafe.Content.Bytes, &authSafe); err != nil {
		return nil, nil, errors.New("a PKCS#12 bundle that can't be read")
	}
	if len(p.MacData.Mac.Digest) > 0 {
		if err := checkMAC(p.MacData, authSafe, passphrase, bud); err != nil {
			return nil, nil, err
		}
	}
	var infos []contentInfo
	if _, err := asn1.Unmarshal(authSafe, &infos); err != nil {
		return nil, nil, errors.New("a PKCS#12 bundle that can't be read")
	}
	var key crypto.Signer
	var certs []*x509.Certificate
	for _, ci := range infos {
		var contents []byte
		switch {
		case ci.ContentType.Equal(oidData):
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &contents); err != nil {
				return nil, nil, err
			}
		case ci.ContentType.Equal(oidEncryptedData):
			var ed encryptedData
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err != nil {
				return nil, nil, err
			}
			plain, err := decrypt(ed.Info.Algorithm, ed.Info.Content, []byte(passphrase), bud)
			if err != nil {
				return nil, nil, err
			}
			contents = plain
		default:
			return nil, nil, fmt.Errorf("a PKCS#12 content type this can't read (%v)", ci.ContentType)
		}
		var bags []safeBag
		if _, err := asn1.Unmarshal(contents, &bags); err != nil {
			if len(p.MacData.Mac.Digest) == 0 {
				return nil, nil, ErrPassphrase
			}
			return nil, nil, err
		}
		for _, b := range bags {
			switch {
			case b.ID.Equal(oidCertBag):
				var cb certBag
				if _, err := asn1.Unmarshal(b.Value.Bytes, &cb); err != nil || !cb.ID.Equal(oidX509Cert) {
					continue
				}
				c, err := x509.ParseCertificate(cb.Data)
				if err != nil {
					return nil, nil, err
				}
				certs = append(certs, c)
			case b.ID.Equal(oidShroudedKeyBag):
				plain, err := decryptPKCS8(b.Value.Bytes, []byte(passphrase), bud)
				if err != nil {
					return nil, nil, err
				}
				if key, err = ParseKey(plain, ""); err != nil {
					return nil, nil, err
				}
			case b.ID.Equal(oidKeyBag):
				k, err := ParseKey(b.Value.Bytes, "")
				if err != nil {
					return nil, nil, err
				}
				key = k
			}
		}
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("the bundle holds no certificate")
	}
	ordered, err := Order(certs, key)
	if err != nil {
		return nil, nil, err
	}
	return key, ordered, nil
}

func checkMAC(m macData, content []byte, passphrase string, bud *kdfBudget) error {
	alg := m.Mac.Algorithm.Algorithm
	var h func() hash.Hash
	var u, v int
	switch {
	case alg.Equal(oidSHA1):
		h, u, v = sha1.New, 20, 64
	case alg.Equal(oidSHA256):
		h, u, v = sha256.New, 32, 64
	case alg.Equal(oidSHA384):
		h, u, v = sha512.New384, 48, 128
	case alg.Equal(oidSHA512):
		h, u, v = sha512.New, 64, 128
	case alg.Equal(oidPBMAC1):
		return errors.New("the bundle's MAC is PBMAC1, which this can't check yet: export it with a SHA-256 MAC")
	default:
		return fmt.Errorf("a MAC algorithm this can't check (%v)", alg)
	}
	if m.Iterations < 1 || m.Iterations > maxKDFIterations {
		return errors.New("a MAC iteration count out of range")
	}
	if err := bud.spend(m.Iterations); err != nil {
		return err
	}
	key := pkcs12KDF(h, u, v, m.Salt, bmp(passphrase), m.Iterations, 3, u)
	mac := hmac.New(h, key)
	mac.Write(content)
	if !hmac.Equal(mac.Sum(nil), m.Mac.Digest) {
		return ErrPassphrase
	}
	return nil
}

// maxKDFIterations is the most key-derivation iterations one bundle may ask for in all, across its MAC and
// every part, and the most one part may ask for. Tools write 2,048 to 600,000 for each. maxPKCS12Parts is
// how many parts, with their keys, one bundle may have.
const (
	maxKDFIterations = 10_000_000
	maxPKCS12Parts   = 64
)

// kdfBudget is the work a bundle may make a decode do. A nil budget bounds only the single count.
type kdfBudget struct {
	ctx   context.Context
	left  int
	parts int
}

// spend takes n iterations, and one part, out of the budget, or says it is spent or the work was asked to stop.
func (b *kdfBudget) spend(n int) error {
	if b == nil {
		return nil
	}
	if b.ctx != nil {
		if err := b.ctx.Err(); err != nil {
			return fmt.Errorf("the import was stopped: %w", err)
		}
	}
	b.parts++
	if b.parts > maxPKCS12Parts {
		return errors.New("the bundle has too many encrypted parts")
	}
	if n > b.left {
		return errors.New("the bundle asks for more key-derivation work in all than an import allows")
	}
	b.left -= n
	return nil
}
