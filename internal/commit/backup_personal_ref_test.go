package commit_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/testbox"
)

// A personal backup's TOTP secret is stored under a reference of its own, never under the
// reference the file names. A file naming the reference of a secret that is in the store used to be
// answered by whether its value equalled the stored one: a test of guesses at any secret. Now a
// right guess and a wrong one are answered alike, and the stored secret is left as it was. The
// control is a file with a reference that is not in the store, which restores and enrols the user.
func TestRestorePersonalNeverStoresUnderTheFilesReference(t *testing.T) {
	src := newTOTPBox(t)
	src.enrol()
	root := testbox.Admin("root")
	data, _, err := src.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}

	dst := newTOTPBox(t)
	stored := []byte("a password somebody chose")
	ref, err := dst.Engine.Secrets().Put(stored)
	if err != nil {
		t.Fatal(err)
	}
	pointed := func(value string) []byte {
		return reseal(t, data, func(p *backup.Personal) {
			var tb struct {
				Records map[string]map[string]any `json:"records"`
				Secrets map[string][]byte         `json:"secrets"`
			}
			if err := json.Unmarshal(p.TOTP, &tb); err != nil {
				t.Fatal(err)
			}
			for _, r := range tb.Records {
				r["secret"] = ref
			}
			tb.Secrets = map[string][]byte{ref: []byte(value)}
			p.TOTP, _ = json.Marshal(tb)
		})
	}
	_, errRight := dst.Engine.RestorePersonal(root, bytes.NewReader(pointed(string(stored))), bakPass)
	_, errWrong := dst.Engine.RestorePersonal(root, bytes.NewReader(pointed("a wrong guess")), bakPass)
	if errWrong != nil && strings.Contains(errWrong.Error(), "different value") {
		t.Errorf("a wrong guess is told so: %v", errWrong)
	}
	if (errRight == nil) != (errWrong == nil) {
		t.Errorf("a right guess gave %v and a wrong one %v", errRight, errWrong)
	}
	got, err := dst.Engine.Secrets().Get(ref)
	if err != nil || !bytes.Equal(got, stored) {
		t.Errorf("the stored secret is now %q, %v", got, err)
	}
	// Control: a file naming a reference the store doesn't hold restores, and enrols the user.
	fresh := newTOTPBox(t)
	if _, err := fresh.Engine.RestorePersonal(root, bytes.NewReader(data), bakPass); err != nil || !fresh.Engine.TOTPEnrolled("alice") {
		t.Errorf("control: %v", err)
	}
}
