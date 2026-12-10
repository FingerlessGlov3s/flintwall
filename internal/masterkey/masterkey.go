// Package masterkey keeps the secret store's master key (D-14): sealed to the TPM when
// the box has one, otherwise in a root-only key file. With a TPM, a recovery key, shown once,
// can unwrap a copy of the master key on new hardware and seal it to the new TPM.
//
// The files, all in one directory on a dataset excluded from backups:
//
//	master.key       the key itself, 32 bytes, mode 0600, when there's no TPM
//	master.tpm       the key sealed to the TPM, as the TPM's public and private blobs
//	master.recovery  the key encrypted under the recovery key, when one has been made
//
// The master key never leaves this package except to the secret stores, and the recovery key
// is never stored: only what it encrypts.
package masterkey

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"flintwall.org/flintwall/internal/store"
)

// File names in the key directory.
const (
	KeyFileName      = "master.key"
	SealedFileName   = "master.tpm"
	RecoveryFileName = "master.recovery"
)

// Modes.
const (
	ModeFile = "file"
	ModeTPM  = "tpm"
)

// Policies a sealed key can have (D-14): none, so no firmware update or revert can make secrets
// unreadable, or PCR 7, the Secure Boot state, for an operator who wants that bound too.
const (
	PolicyNone = "none"
	PolicyPCR7 = "pcr7"
)

// Options say where the key lives and how to reach the TPM.
type Options struct {
	Dir string
	// TPM opens the TPM, or is nil when the box has none. It's opened for each operation and
	// closed after, so nothing holds the device.
	TPM OpenTPM
	// Probe looks for the TPM each time one is needed, and is used instead of TPM when set. A TPM
	// whose driver or device node appears a little after the daemon starts is then found when it
	// does, rather than being missed for the life of the process (A-1032).
	Probe func() OpenTPM
	// Advertised says whether the platform has a TPM at all (its driver has registered one), though
	// the device may not be usable yet. With no key on disk and a TPM advertised, Open waits up to
	// Wait for it, and then stays locked rather than make a key file that never moves to the TPM.
	Advertised func() bool
	Wait       time.Duration
	// RetryEvery is the least time between Key's attempts to unlock a key that is locked only for
	// want of a TPM. Default 5 s.
	RetryEvery time.Duration
	Now        func() time.Time
	// Stores are the secret stores the key opens. With no key on disk and a secret in one of them, no
	// key is made, as the key's dataset may just not have mounted: the keeper stays locked and says so
	// Empty makes a key whatever is on disk, as the installer's --init-master-key does.
	Stores []string

	// seal and unseal are the TPM operations, replaceable by tests that have no TPM.
	seal   func(t tpmConn, key []byte, policy string, expectSRK []byte) (sealedFile, error)
	unseal func(tpmConn, sealedFile) ([]byte, error)
}

// Status is what /system/master-key shows. Nothing in it says anything about the key's value.
type Status struct {
	Mode       string `json:"mode"`
	Locked     bool   `json:"locked"`
	Reason     string `json:"reason,omitempty"`
	TPMPresent bool   `json:"tpm-present"`
	Policy     string `json:"policy,omitempty"`
	// Recovery says whether a recovery key exists, and when and under which id it was made.
	Recovery        bool      `json:"recovery-key"`
	RecoveryCreated time.Time `json:"recovery-key-created,omitzero"`
	RecoveryID      string    `json:"recovery-key-id,omitempty"`
	// TPMIdentity says whether the sealed key's TPM is known by the name of its storage root key:
	// "recorded", "unrecorded" for a key sealed before the name was kept (it is kept at the next
	// start), or "changed" when a TPM answered with another name and was refused.
	TPMIdentity string `json:"tpm-identity,omitempty"`
	// Exposed names key files that others than root can read or write.
	Exposed []string `json:"exposed,omitempty"`
}

// Keeper holds the master key. It's a store.KeySource.
//
// Lock order: ops, then store.Secrets.mu, then mu. Nothing that holds a later lock may
// wait for an earlier one.
//   - ops serialises what changes the key or its files (Recover, Reseal, NewRecoveryKey), and is
//     held across the slow work: TPM sealing, unwrapping, and Recover's check against the secret
//     stores, which takes their locks.
//   - mu guards the fields only, and is held briefly: never across a callback, a TPM operation or
//     another lock. A store holds its own lock while it asks Key for the key, so Key must never
//     wait for anything but mu.
type Keeper struct {
	o      Options
	ops    sync.Mutex
	mu     sync.Mutex
	key    []byte
	mode   string
	policy string
	reason string // why it's locked

	// retry is set while the key is locked only because the TPM wasn't there or wouldn't open,
	// which can pass; fresh is set when there's no key yet at all, not even a sealed one. tried is
	// when Key last tried. All under mu.
	retry, fresh bool
	tried        time.Time
	// changed is set when a TPM named its storage root key differently from the name kept beside the
	// sealed key, and was refused. Under mu.
	changed bool
}

// Open finds the key, unsealing it if it's sealed, or makes one on a new box: sealed to the TPM
// if there is one, with no policy and no recovery key yet, or a key file if not. A sealed key
// that won't unseal leaves the keeper locked, with the reason, rather than failing: the box still
// has to come up, and recover is how it's unlocked. Only what can't be decided safely, such as
// both a key file and a sealed key, is an error.
func Open(o Options) (*Keeper, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.RetryEvery <= 0 {
		o.RetryEvery = 5 * time.Second
	}
	if o.seal == nil {
		o.seal = seal
	}
	if o.unseal == nil {
		o.unseal = unseal
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	k := &Keeper{o: o}
	// missing is set when a new key is called for but secrets exist: the keeper is locked, and says
	// why, rather than make a key that would lose them.
	missing := func() (*Keeper, bool) {
		s := store.HoldsSecrets(o.Stores...)
		if s == "" {
			return nil, false
		}
		k.mode, k.reason = ModeFile, store.ErrKeyMissingWithSecrets(k.path(KeyFileName), s).Error()
		k.reason = strings.TrimPrefix(k.reason, store.ErrKeyLocked.Error()+": ")
		return k, true
	}
	_, fileErr := os.Stat(k.path(KeyFileName))
	_, sealErr := os.Stat(k.path(SealedFileName))
	hasFile, hasSealed := fileErr == nil, sealErr == nil
	switch {
	case hasFile && hasSealed:
		return nil, fmt.Errorf("master key: both %s and %s exist in %s, and which holds the key can't be guessed: remove the one that doesn't", KeyFileName, SealedFileName, o.Dir)
	case hasFile:
		k.mode = ModeFile
		key, err := store.KeyFile{Path: k.path(KeyFileName)}.Key()
		if err != nil {
			return nil, err
		}
		k.key = key
	case hasSealed:
		k.mode = ModeTPM
		sf, err := k.readSealed()
		if err != nil {
			k.reason = err.Error()
			return k, nil
		}
		k.policy = sf.Policy
		k.key, k.reason, k.retry, k.changed = k.unsealNow(sf)
		k.tried = o.Now()
		if k.key != nil {
			k.adoptName(sf, k.key)
		}
	case fileExists(k.path(RecoveryFileName)):
		// A recovery copy with no key beside it: the sealed key was lost. Making a new key would
		// leave every secret unreadable, so wait for the recovery key instead.
		k.mode = ModeTPM
		k.reason = SealedFileName + " is missing, and " + RecoveryFileName + " is there: recover with the recovery key"
		return k, nil
	case k.tpm() != nil || k.waitForTPM():
		if lk, ok := missing(); ok {
			return lk, nil
		}
		key, err := newKey()
		if err != nil {
			return nil, err
		}
		if err := k.sealAndWrite(key, PolicyNone, nil); err != nil {
			return nil, fmt.Errorf("master key: sealing a new key to the TPM: %w", err)
		}
		k.mode, k.policy, k.key = ModeTPM, PolicyNone, key
	case o.Advertised != nil && o.Advertised():
		// The platform has a TPM and it isn't usable yet. A key file made now would stay a file for
		// good, with no recovery key, on a box that has a TPM: stay locked and look again.
		k.mode, k.fresh, k.retry, k.tried = ModeTPM, true, true, o.Now()
		k.reason = "this box has a TPM that isn't usable yet, so there's no master key yet: waiting for it rather than keeping the key in a file (start with --tpm=none to keep it in a file)"
		return k, nil
	default:
		k.mode = ModeFile
		key, err := store.KeyFile{Path: k.path(KeyFileName), Stores: o.Stores}.Key()
		if errors.Is(err, store.ErrKeyLocked) {
			k.reason = strings.TrimPrefix(err.Error(), store.ErrKeyLocked.Error()+": ")
			return k, nil
		}
		if err != nil {
			return nil, err
		}
		k.key = key
	}
	return k, nil
}

// tpm is the way to open the TPM now, or nil when there is none.
func (k *Keeper) tpm() OpenTPM {
	if k.o.Probe != nil {
		return k.o.Probe()
	}
	return k.o.TPM
}

// waitForTPM waits up to Wait for a TPM the platform advertises to become usable, and says
// whether it did.
func (k *Keeper) waitForTPM() bool {
	if k.o.Advertised == nil || k.o.Wait <= 0 || !k.o.Advertised() {
		return false
	}
	deadline := time.Now().Add(k.o.Wait)
	for time.Now().Before(deadline) {
		if k.tpm() != nil {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return k.tpm() != nil
}

// unsealNow unseals sf, or says why it can't and whether looking again may help. It does TPM
// work, so it is never called with mu held.
//
// changed says the TPM was refused for naming its storage root key otherwise than the name kept
// beside the sealed key (A-2264): the key stays locked, as for one that will not unseal, and only the
// recovery key opens it.
func (k *Keeper) unsealNow(sf sealedFile) (key []byte, reason string, retry, changed bool) {
	open := k.tpm()
	if open == nil {
		// The TPM's driver may only be slow to come up.
		return nil, "the key is sealed to a TPM, and this box has none: recover with the recovery key", true, false
	}
	key, err := withTPM(open, func(t tpmConn) ([]byte, error) { return k.o.unseal(t, sf) })
	if errors.Is(err, ErrTPMChanged) {
		return nil, "this TPM's storage root key is not the one the key was sealed under, as on new hardware, a cleared TPM or something answering in its place on the bus, so it was refused: recover with the recovery key", false, true
	}
	if err != nil {
		// An unseal the TPM refused won't pass by waiting; one that couldn't open the TPM might.
		return nil, "the TPM won't unseal the key, as on new hardware, a cleared TPM or a changed boot state under the pcr7 policy: recover with the recovery key (" + err.Error() + ")", errors.Is(err, errOpenTPM), false
	}
	return key, "", false, false
}

// adoptName keeps the storage root key's name beside a key that was sealed before it was kept, by
// sealing it again (which checks the new blob unseals before it replaces the old one). If that fails
// the file is as it was and Status says the name is unrecorded.
func (k *Keeper) adoptName(sf sealedFile, key []byte) {
	if len(sf.SRKName) > 0 {
		return
	}
	_ = k.sealAndWrite(key, sf.Policy, nil)
}

// tryUnlock is Key's second chance: when the key is locked only because the TPM wasn't there or
// wouldn't open, look again, at most once in RetryEvery. It never waits: if ops is busy (a recover
// is running) it does nothing, because a caller of Key may be holding a store's lock that Recover
// is waiting for.
func (k *Keeper) tryUnlock() {
	k.mu.Lock()
	due := k.key == nil && k.retry && k.o.Now().Sub(k.tried) >= k.o.RetryEvery
	k.mu.Unlock()
	if !due || !k.ops.TryLock() {
		return
	}
	defer k.ops.Unlock()
	k.mu.Lock()
	if k.key != nil || !k.retry || k.o.Now().Sub(k.tried) < k.o.RetryEvery {
		k.mu.Unlock()
		return
	}
	k.tried = k.o.Now()
	fresh := k.fresh
	k.mu.Unlock()

	// ops is held, and only code under it changes the key and the files, so what's decided here
	// holds until it's stored.
	if fresh {
		_, fileErr := os.Stat(k.path(KeyFileName))
		_, sealErr := os.Stat(k.path(SealedFileName))
		if fileErr == nil || sealErr == nil || k.tpm() == nil {
			return
		}
		if store.HoldsSecrets(k.o.Stores...) != "" {
			return // the key is missing, not new: it stays locked
		}
		key, err := newKey()
		if err == nil {
			err = k.sealAndWrite(key, PolicyNone, nil)
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		if err != nil {
			k.reason = "sealing a new key to the TPM: " + err.Error()
			return
		}
		k.mode, k.policy, k.key, k.reason, k.retry, k.fresh = ModeTPM, PolicyNone, key, "", false, false
		return
	}
	sf, err := k.readSealed()
	if err != nil {
		return
	}
	key, reason, retry, changed := k.unsealNow(sf)
	if key != nil {
		k.adoptName(sf, key)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.policy, k.key, k.reason, k.retry, k.changed = sf.Policy, key, reason, retry, changed
}

func (k *Keeper) path(name string) string { return filepath.Join(k.o.Dir, name) }

// Key gives the master key, or store.ErrKeyLocked with the reason.
func (k *Keeper) Key() ([]byte, error) {
	k.tryUnlock()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key == nil {
		return nil, fmt.Errorf("%w: %s", store.ErrKeyLocked, k.reason)
	}
	return k.key, nil
}

// Status reports the mode and state.
func (k *Keeper) Status() Status {
	present := k.tpm() != nil
	k.mu.Lock()
	defer k.mu.Unlock()
	s := Status{Mode: k.mode, Locked: k.key == nil, Reason: k.reason, TPMPresent: present, Policy: k.policy}
	if k.mode == ModeFile {
		s.Policy = ""
	} else if sf, err := k.readSealed(); err == nil {
		s.TPMIdentity = "unrecorded"
		if len(sf.SRKName) > 0 {
			s.TPMIdentity = "recorded"
		}
	}
	if k.changed {
		s.TPMIdentity = "changed"
	}
	if rf, err := k.readRecovery(); err == nil {
		s.Recovery, s.RecoveryCreated, s.RecoveryID = true, rf.Created, rf.ID
	}
	s.Exposed = k.Exposed()
	return s
}

func newKey() ([]byte, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	_, err := rand.Read(key)
	return key, err
}

// sealedFile is master.tpm.
type sealedFile struct {
	Version int    `json:"version"`
	Policy  string `json:"policy"`
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
	// SRKName is the name the TPM gave its storage root key when this was first sealed (A-2264). Later
	// seals and unseals refuse a TPM that names it otherwise. Empty on a file from before it was kept.
	SRKName []byte `json:"srk-name,omitempty"`
}

func (k *Keeper) readSealed() (sealedFile, error) {
	var sf sealedFile
	data, err := os.ReadFile(k.path(SealedFileName))
	if err != nil {
		return sf, err
	}
	if err := json.Unmarshal(data, &sf); err != nil || sf.Version != 1 {
		return sf, fmt.Errorf("%s can't be read: it isn't a sealed key this release knows", SealedFileName)
	}
	if sf.Policy != PolicyNone && sf.Policy != PolicyPCR7 {
		return sf, fmt.Errorf("%s has an unknown policy %q", SealedFileName, sf.Policy)
	}
	return sf, nil
}

// sealBlob seals key to the TPM and checks the new blob unseals to the same key, writing nothing.
// With expect set, a TPM that names its storage root key otherwise is refused (ErrTPMChanged); with
// none, whatever TPM is there is taken, and its name goes in the blob.
func (k *Keeper) sealBlob(key []byte, policy string, expect []byte) (sealedFile, error) {
	open := k.tpm()
	if open == nil {
		return sealedFile{}, errors.New("this box has no TPM")
	}
	return withTPM(open, func(t tpmConn) (sealedFile, error) {
		sf, err := k.o.seal(t, key, policy, expect)
		if err != nil {
			return sf, err
		}
		back, err := k.o.unseal(t, sf)
		if err != nil {
			return sf, fmt.Errorf("the new sealed key won't unseal: %w", err)
		}
		if string(back) != string(key) {
			return sf, errors.New("the new sealed key unseals to something else")
		}
		return sf, nil
	})
}

func marshalSealed(sf sealedFile) ([]byte, error) {
	data, err := json.MarshalIndent(sf, "", " ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// sealAndWrite seals key to the TPM and replaces master.tpm, but only after unsealing the new
// blob and getting the same key back, so a blob that can't be opened is never written. expect is the
// storage root key name the TPM must answer with: nil for a first seal and for Recover, where a
// new TPM is the point and the recovery key has proved who is asking.
func (k *Keeper) sealAndWrite(key []byte, policy string, expect []byte) error {
	sf, err := k.sealBlob(key, policy, expect)
	if err != nil {
		if errors.Is(err, ErrTPMChanged) {
			k.mu.Lock()
			k.changed = true
			k.mu.Unlock()
			return fmt.Errorf("%w: nothing was sealed", err)
		}
		return err
	}
	data, err := marshalSealed(sf)
	if err != nil {
		return err
	}
	if err := store.WriteAtomic(k.path(SealedFileName), data, 0o600); err != nil {
		return err
	}
	k.mu.Lock()
	k.changed = false
	k.mu.Unlock()
	return nil
}

// keptName is the storage root key name kept in master.tpm, or nil when there is none.
func (k *Keeper) keptName() []byte {
	if sf, err := k.readSealed(); err == nil {
		return sf.SRKName
	}
	return nil
}

// Reseal seals the key again under another policy. It's what /system/master-key tpm-policy
// changes do.
func (k *Keeper) Reseal(policy string) error {
	if policy != PolicyNone && policy != PolicyPCR7 {
		return fmt.Errorf("no policy %q", policy)
	}
	k.ops.Lock()
	defer k.ops.Unlock()
	k.mu.Lock()
	mode, key := k.mode, k.key
	k.mu.Unlock()
	if mode != ModeTPM || k.tpm() == nil {
		return errors.New("this box keeps its key in a file: there's no TPM to seal it to")
	}
	if key == nil {
		return errors.New("the key is locked: recover it first")
	}
	if err := k.sealAndWrite(key, policy, k.keptName()); err != nil {
		return err
	}
	k.mu.Lock()
	k.policy = policy
	k.mu.Unlock()
	return nil
}

// recoveryFile is master.recovery: the master key under a key derived from the recovery key.
type recoveryFile struct {
	Version    int       `json:"version"`
	ID         string    `json:"id"`
	Created    time.Time `json:"created"`
	Salt       []byte    `json:"salt"`
	Nonce      []byte    `json:"nonce"`
	Ciphertext []byte    `json:"ciphertext"`
}

func (k *Keeper) readRecovery() (recoveryFile, error) {
	var rf recoveryFile
	data, err := os.ReadFile(k.path(RecoveryFileName))
	if err != nil {
		return rf, err
	}
	if err := json.Unmarshal(data, &rf); err != nil || rf.Version != 1 {
		return rf, fmt.Errorf("%s can't be read", RecoveryFileName)
	}
	return rf, nil
}

// NewRecoveryKey makes a recovery key, retiring any older one, and returns it: the only time it's
// ever shown. Only a sealed key has one: a key file moves with the disks (D-14).
func (k *Keeper) NewRecoveryKey() (string, error) {
	k.ops.Lock()
	defer k.ops.Unlock()
	k.mu.Lock()
	mode, key := k.mode, k.key
	k.mu.Unlock()
	if mode != ModeTPM {
		return "", &Refusal{Msg: "this box keeps its key in a file, which moves with the disks, so there's no recovery key"}
	}
	if key == nil {
		return "", &Refusal{Msg: "the key is locked: recover it first"}
	}
	text, raw, err := newRecoveryKey()
	if err != nil {
		return "", err
	}
	rf, err := wrap(key, raw, k.o.Now())
	if err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(rf, "", " ")
	if err != nil {
		return "", err
	}
	if err := store.WriteAtomic(k.path(RecoveryFileName), append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	return text, nil
}

// Recover unlocks a locked key with the recovery key: it unwraps the copy in master.recovery,
// checks it with opens (the secret store, so a key that opens nothing on disk is refused), and
// seals it to this box's TPM, or writes it as a key file on a box with none. Nothing on disk
// changes until the key is known to be right.
//
// opens is run without mu held, as it takes the stores' locks and a store holds its lock while it
// asks Key. ops is held throughout, so no other recover, reseal or new recovery key runs
// in between, and only Recover sets the key while it's locked, so the key is still nil when it's
// set at the end. Until then Key answers locked, as it should.
func (k *Keeper) Recover(text string, opens func([]byte) bool) error {
	k.ops.Lock()
	defer k.ops.Unlock()
	k.mu.Lock()
	unlocked, policy := k.key != nil, k.policy
	k.mu.Unlock()
	if unlocked {
		return &Refusal{Msg: "the key isn't locked: there's nothing to recover"}
	}
	raw, err := parseRecoveryKey(text)
	if err != nil {
		return err
	}
	rf, err := k.readRecovery()
	if errors.Is(err, fs.ErrNotExist) {
		return &Refusal{Msg: "there's no " + RecoveryFileName + ": no recovery key was ever made on this box, so the secrets need entering again"}
	}
	if err != nil {
		return err
	}
	key, err := unwrap(rf, raw)
	if err != nil {
		return err
	}
	if opens != nil && !opens(key) {
		return &Refusal{Arg: "recovery-key", Msg: "the recovered key doesn't open the secrets on disk"}
	}
	if policy == "" {
		policy = PolicyNone
	}
	mode := ModeFile
	if k.tpm() != nil {
		if err := k.sealAndWrite(key, policy, nil); err != nil {
			return fmt.Errorf("sealing the recovered key to this TPM: %w", err)
		}
		mode = ModeTPM
	} else {
		// New hardware with no TPM: the key file is how such a box keeps it (D-14). The
		// recovery file stays, so it can be sealed again on a box that has one.
		//
		// The sealed file is moved aside before the key file is written, never removed after
		// Open refuses a directory holding both, so a crash or a failed remove between
		// the two steps must not leave both: moved aside first, the worst a crash leaves is
		// neither, which is a locked box that recover can open again. Open ignores the .old file.
		old := k.path(SealedFileName + ".old")
		_ = os.Remove(old)
		moved := true
		if err := os.Rename(k.path(SealedFileName), old); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			moved = false
		}
		if err := store.WriteAtomic(k.path(KeyFileName), key, 0o600); err != nil {
			if moved {
				_ = os.Rename(old, k.path(SealedFileName))
			}
			return err
		}
		_ = os.Remove(old) // best effort: a stale copy that stays is harmless
		policy = ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key != nil {
		// Can't happen while ops is held; refuse rather than replace a key in use.
		return errors.New("the key was unlocked while recovering: nothing replaced")
	}
	k.mode, k.policy, k.key, k.reason, k.changed = mode, policy, key, "", false
	return nil
}

// SealToTPM moves a key kept in a file into the TPM, on a box whose TPM was not usable when the key
// was first made. The key is sealed and the blob checked to unseal before anything on disk changes;
// then the sealed file is written under a name Open ignores, the key file is moved aside, and the
// sealed file is put in its place. Open refuses a directory holding both files, so the key file is
// never left beside master.tpm: a crash between the two renames leaves neither, which is a locked
// box (the secrets are there, so Open makes no new key) with the old key in master.key.old, and
// moving it back is the way out. The key file is removed once the sealed file is in place. No
// recovery key exists after this: the no-recovery-key alarm says to make one.
func (k *Keeper) SealToTPM() error {
	k.ops.Lock()
	defer k.ops.Unlock()
	k.mu.Lock()
	mode, key := k.mode, k.key
	k.mu.Unlock()
	if mode != ModeFile {
		return &Refusal{Msg: "this box's key is already sealed to a TPM"}
	}
	if key == nil {
		return &Refusal{Msg: "the key is locked: there is nothing to seal"}
	}
	if k.tpm() == nil {
		return &Refusal{Msg: "this box has no TPM that can be opened now"}
	}
	sf, err := k.sealBlob(key, PolicyNone, nil)
	if err != nil {
		return fmt.Errorf("sealing the key to the TPM: %w", err)
	}
	data, err := marshalSealed(sf)
	if err != nil {
		return err
	}
	next := k.path(SealedFileName + ".new")
	if err := store.WriteAtomic(next, data, 0o600); err != nil {
		return err
	}
	old := k.path(KeyFileName + ".old")
	_ = os.Remove(old)
	if err := os.Rename(k.path(KeyFileName), old); err != nil {
		_ = os.Remove(next)
		return err
	}
	if err := os.Rename(next, k.path(SealedFileName)); err != nil {
		_ = os.Rename(old, k.path(KeyFileName))
		_ = os.Remove(next)
		return err
	}
	_ = os.Remove(old)
	k.mu.Lock()
	k.mode, k.policy, k.changed = ModeTPM, PolicyNone, false
	k.mu.Unlock()
	return nil
}
