package masterkey

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/masterkey"
	"flintwall.org/flintwall/internal/recon"
)

// A key that can't do what is asked, in the state it is in, is a refusal of the state; a recovery key that
// is wrong is the argument's; a fault of the box stays plain.
func TestMasterKeyActionRefusals(t *testing.T) {
	k, err := masterkey.Open(masterkey.Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s := New(k)

	// A key kept in a file has no recovery key, and no TPM to be sealed into.
	for _, name := range []string{"new-recovery-key", "seal-to-tpm", "recover"} {
		_, err := s.Action(context.Background(), "/system/master-key", name, nil, "", map[string]any{"recovery-key": "x"})
		var se *recon.StateError
		if !errors.As(err, &se) || se.Code != "E-MASTERKEY-2" {
			t.Errorf("%s on a key kept in a file: %#v", name, err)
		}
	}

	var ae *recon.ArgError
	err = refusal(&masterkey.Refusal{Arg: "recovery-key", Msg: "that isn't a recovery key"})
	if !errors.As(err, &ae) || ae.Arg != "recovery-key" || ae.Code != "E-MASTERKEY-1" {
		t.Errorf("a wrong recovery key: %#v", err)
	}
	plain := errors.New("disk full")
	if refusal(plain) != plain {
		t.Error("a fault of the box was made into a refusal")
	}
}
