package masterkey

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// OpenTPM opens a connection to the TPM.
type OpenTPM func() (transport.TPMCloser, error)

type tpmConn = transport.TPM

// errOpenTPM marks a TPM that could not be opened, which can pass, unlike one that refuses a key.
var errOpenTPM = errors.New("the TPM could not be opened")

// ErrTPMChanged marks a TPM whose storage root key is not the one a key was sealed under: another
// TPM, a cleared one, or something answering for it on the bus. It is refused, never used.
var ErrTPMChanged = errors.New("the TPM's storage root key is not the one the key was sealed under")

// checkSRKName compares the name the TPM gave its storage root key with the one kept beside the
// sealed key. With nothing kept (a first seal, or a key sealed before the name was kept) there is
// nothing to compare with.
func checkSRKName(want, got []byte) error {
	if len(want) == 0 || bytes.Equal(want, got) {
		return nil
	}
	return ErrTPMChanged
}

// withTPM opens the TPM for one operation and closes it after.
func withTPM[T any](open OpenTPM, f func(tpmConn) (T, error)) (T, error) {
	var zero T
	t, err := open()
	if err != nil {
		return zero, fmt.Errorf("opening the TPM: %w: %w", errOpenTPM, err)
	}
	defer t.Close()
	return f(t)
}

// pcr7 is the selection the pcr7 policy covers: PCR 7 in the SHA-256 bank, the Secure Boot state.
var pcr7 = tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
	{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(7)},
}}

// srk makes the storage root key: the TCG's reference ECC P-256 template under the owner
// hierarchy, which the TPM derives from its owner seed, so it's the same key every time on the
// same TPM, and a different one on another TPM or after the TPM is cleared. Nothing is kept in
// the TPM's own memory between boots. The owner's authorisation is taken to be empty, as it is
// on a TPM no other software has taken ownership of.
//
// The name the TPM gives the key is compared with want, when there is one, before the key is used for
// anything: a session salted to a key the TPM names differently would carry the master key to
// whoever answered. A mismatch is ErrTPMChanged.
func srk(t tpmConn, want []byte) (*tpm2.CreatePrimaryResponse, func(), error) {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(t)
	if err != nil {
		return nil, nil, fmt.Errorf("making the storage root key: %w", err)
	}
	flush := func() { tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(t) }
	if err := checkSRKName(want, rsp.Name.Buffer); err != nil {
		flush()
		return nil, nil, err
	}
	return rsp, flush, nil
}

// pcr7Policy is the policy digest for PCR 7 as it reads now.
func pcr7Policy(t tpmConn) ([]byte, error) {
	rsp, err := tpm2.PCRRead{PCRSelectionIn: pcr7}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("reading PCR 7: %w", err)
	}
	if len(rsp.PCRValues.Digests) != 1 {
		return nil, errors.New("the TPM has no SHA-256 PCR 7")
	}
	values := sha256.Sum256(rsp.PCRValues.Digests[0].Buffer)
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		return nil, err
	}
	if err := (tpm2.PolicyPCR{PcrDigest: tpm2.TPM2BDigest{Buffer: values[:]}, Pcrs: pcr7}).Update(calc); err != nil {
		return nil, err
	}
	return calc.Hash().Digest, nil
}

// seal makes a sealed data object holding key under the storage root key. It's fixed to this TPM
// and its parent, and exempt from dictionary-attack lockout, as nothing about it is guessed. With
// PolicyNone, an empty authorisation unseals it; with PolicyPCR7, only a policy session with
// PCR 7 as it was when sealed. The storage root key's name goes in the file; with want set, a TPM
// that names its key otherwise is refused.
func seal(t tpmConn, key []byte, policy string, want []byte) (sealedFile, error) {
	parent, flush, err := srk(t, want)
	if err != nil {
		return sealedFile{}, err
	}
	defer flush()
	attrs := tpm2.TPMAObject{FixedTPM: true, FixedParent: true, NoDA: true, UserWithAuth: true}
	var authPolicy []byte
	if policy == PolicyPCR7 {
		if authPolicy, err = pcr7Policy(t); err != nil {
			return sealedFile{}, err
		}
		attrs.UserWithAuth = false
	}
	pub, err := parent.OutPublic.Contents()
	if err != nil {
		return sealedFile{}, err
	}
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: parent.ObjectHandle, Name: parent.Name,
			// The key goes to the TPM encrypted, in a session salted to the storage root key.
			Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(parent.ObjectHandle, *pub))},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: key}),
		}},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256, ObjectAttributes: attrs,
			AuthPolicy: tpm2.TPM2BDigest{Buffer: authPolicy},
		}),
	}.Execute(t)
	if err != nil {
		return sealedFile{}, fmt.Errorf("sealing: %w", err)
	}
	return sealedFile{Version: 1, Policy: policy, Public: tpm2.Marshal(rsp.OutPublic), Private: tpm2.Marshal(rsp.OutPrivate),
		SRKName: bytes.Clone(parent.Name.Buffer)}, nil
}

// unseal loads the sealed object under the storage root key and unseals it, the key coming back
// encrypted in a session salted to the storage root key.
func unseal(t tpmConn, sf sealedFile) ([]byte, error) {
	public, err := tpm2.Unmarshal[tpm2.TPM2BPublic](sf.Public)
	if err != nil {
		return nil, fmt.Errorf("%s's public part can't be read: %w", SealedFileName, err)
	}
	private, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](sf.Private)
	if err != nil {
		return nil, fmt.Errorf("%s's private part can't be read: %w", SealedFileName, err)
	}
	parent, flush, err := srk(t, sf.SRKName)
	if err != nil {
		return nil, err
	}
	defer flush()
	loaded, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: parent.ObjectHandle, Name: parent.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    *private, InPublic: *public,
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("loading the sealed key, which this TPM didn't seal: %w", err)
	}
	defer tpm2.FlushContext{FlushHandle: loaded.ObjectHandle}.Execute(t)
	pub, err := parent.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	salt := []tpm2.AuthOption{tpm2.AESEncryption(128, tpm2.EncryptOut), tpm2.Salted(parent.ObjectHandle, *pub)}
	var auth tpm2.Session
	switch sf.Policy {
	case PolicyNone:
		auth = tpm2.HMAC(tpm2.TPMAlgSHA256, 16, salt...)
	case PolicyPCR7:
		sess, closeSess, err := tpm2.PolicySession(t, tpm2.TPMAlgSHA256, 16, salt...)
		if err != nil {
			return nil, fmt.Errorf("starting a policy session: %w", err)
		}
		defer closeSess()
		// With no digest given, the TPM takes PCR 7 as it is now, and Unseal then fails unless
		// that's what the key was sealed to.
		if _, err := (tpm2.PolicyPCR{PolicySession: sess.Handle(), Pcrs: pcr7}).Execute(t); err != nil {
			return nil, fmt.Errorf("PCR 7 policy: %w", err)
		}
		auth = sess
	default:
		return nil, fmt.Errorf("unknown policy %q", sf.Policy)
	}
	rsp, err := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{Handle: loaded.ObjectHandle, Name: loaded.Name, Auth: auth}}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("unsealing: %w", err)
	}
	return rsp.OutData.Buffer, nil
}
