package commit

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A message about an action never carries the value of a secret-text argument, wherever it came from.
// Controls: the value of an unmarked argument stays (the message is still useful), a short secret is
// left alone rather than blanking a common word, and a message that does not hold it is unchanged.
func TestHideSecretText(t *testing.T) {
	decl := schema.Action{Name: "go", Args: []schema.Field{
		{Name: "passphrase", Type: schema.String(64), SecretText: true},
		{Name: "file", Type: schema.String(64)},
	}}
	args := map[string]any{"passphrase": "correct horse battery", "file": "backup-1.fwb"}
	got := hideSecretText(decl, args, `could not open backup-1.fwb with "correct horse battery": wrong key`)
	if strings.Contains(got, "correct horse") || !strings.Contains(got, "(secret)") {
		t.Errorf("the secret is in the message: %q", got)
	}
	if !strings.Contains(got, "backup-1.fwb") {
		t.Errorf("an ordinary argument was hidden: %q", got)
	}
	if msg := "no such file"; hideSecretText(decl, args, msg) != msg {
		t.Error("a message that holds no secret changed")
	}
	if msg := "bad ab in the file"; hideSecretText(decl, map[string]any{"passphrase": "ab"}, msg) != msg {
		t.Error("a two-byte secret blanked the word it is part of")
	}
	// An IPv6 literal quoted in the message is not a secret and stays.
	if msg := "peer 2001:db8::1 refused"; hideSecretText(decl, args, msg) != msg {
		t.Error("an address was hidden")
	}
}
