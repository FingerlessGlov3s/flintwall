package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/masterkey"
	"flintwall.org/flintwall/internal/store"
)

// keyOptions say where the master key lives and how to reach the TPM (D-14, A-500).
type keyOptions struct {
	file      string
	tpm       string
	device    string
	simulator *string
	init      bool
	stores    []string // the secret stores the key opens
}

func (k *keyOptions) flags() {
	flag.StringVar(&k.file, "key-file", "/var/lib/flintwall/keys/master.key", "the master key's file, on a dataset excluded from backups. Its directory holds the sealed key and the recovery copy too")
	flag.StringVar(&k.tpm, "tpm", "auto", "auto seals a new master key to the TPM when the box has one, and none never uses a TPM")
	flag.StringVar(&k.device, "tpm-device", "/dev/tpmrm0", "the TPM, through the kernel's resource manager")
	flag.BoolVar(&k.init, "init-master-key", false, "make the master key if there's none, print a recovery key if it's sealed to the TPM and has none, and exit: the installer's step, so the recovery key is shown once at install")
	k.simulator = tpmSimulatorFlag()
}

// open finds the key, as the daemon and the installer's step both do.
func (k *keyOptions) open() (*masterkey.Keeper, error) {
	if filepath.Base(k.file) != masterkey.KeyFileName {
		return nil, fmt.Errorf("--key-file must be named %s: the sealed key and the recovery copy go beside it", masterkey.KeyFileName)
	}
	o := masterkey.Options{Dir: filepath.Dir(k.file), Stores: k.stores}
	switch {
	case *k.simulator != "":
		o.TPM = masterkey.Simulator(*k.simulator)
	case k.tpm == "auto":
		// Looked for each time one is needed, and waited for at a first start when the kernel has a
		// TPM that isn't usable yet: its driver can load after this starts.
		o.Probe = func() masterkey.OpenTPM { return masterkey.Device(k.device) }
		o.Advertised = masterkey.Advertised
		o.Wait = 15 * time.Second
	case k.tpm == "none":
	default:
		return nil, fmt.Errorf("--tpm is auto or none, not %q", k.tpm)
	}
	return masterkey.Open(o)
}

// initKey is --init-master-key: the recovery key goes to stdout, once, and nowhere else.
func (k *keyOptions) initKey(root string) error {
	// A box with no key and secrets on disk: the key is started over and those secrets are given up. They
	// can't be opened by the new key, so they are moved aside (A-1743) once it exists.
	dir := filepath.Dir(k.file)
	noKey := true
	for _, n := range []string{masterkey.KeyFileName, masterkey.SealedFileName, masterkey.RecoveryFileName} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			noKey = false
		}
	}
	stores := commit.SecretStores(root)
	giveUp := noKey && store.HoldsSecrets(stores...) != ""
	keeper, err := k.open()
	if err != nil {
		return err
	}
	if giveUp && !keeper.Status().Locked {
		moved, err := store.MoveSecretsAside(root, stores, time.Now())
		if err != nil {
			return fmt.Errorf("the new master key can't open the old secrets, and moving them aside failed after %d: %w", len(moved), err)
		}
		fmt.Fprintf(os.Stderr, "The old master key was gone, so the %d secret(s) it sealed are given up. They were moved to %s, kept for forensics, and the configuration now names each one that has to be entered again.\n", len(moved), filepath.Join(root, store.GivenUpDir))
	}
	st := keeper.Status()
	switch {
	case st.Locked:
		return errors.New("the master key is locked: " + st.Reason)
	case st.Mode != masterkey.ModeTPM:
		fmt.Fprintln(os.Stderr, "The master key is in a key file: this box has no TPM, so there's no recovery key. The key file moves with the disks.")
		return nil
	case st.Recovery:
		fmt.Fprintln(os.Stderr, "The master key already has a recovery key. /system/master-key new-recovery-key makes another.")
		return nil
	}
	text, err := keeper.NewRecoveryKey()
	if err != nil {
		return err
	}
	fmt.Println(text)
	return nil
}
