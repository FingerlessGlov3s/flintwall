package repotest

import (
	"regexp"
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// An action argument that holds a secret as plain text is marked secret-text in the schema, so the CLI
// and the web UI ask for it with no echo and keep it out of history and logs. This walks every action
// argument and requires one whose name says key, password, passphrase, secret, code, token, pkcs12 or
// psk to be marked, or to be in notSecretArgs with the reason it is not. A bool, an enum, a number or a
// duration holds no text secret, so it is not asked about.

var secretArgName = regexp.MustCompile(`key|password|passphrase|secret|code|token|pkcs12|psk`)

// notSecretArgs are action arguments with a secret-looking name that are not secrets, and why.
var notSecretArgs = map[string]string{
	"/system/update trust-key key":            "a public signing key, which is meant to be read and compared",
	"/system/user/ssh-key import keys":        "public keys, which are listed back in the clear",
	"/system/addon install accept-key-change": "a yes or no, not a key",
}

func TestActionSecretArgsAreMarked(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	marked, checked := 0, 0
	for _, o := range reg.Meta() {
		for _, a := range o.Actions {
			for _, x := range a.Args {
				id := o.Path + " " + a.Name + " " + x.Name
				if x.SecretText {
					marked++
				}
				if !secretArgName.MatchString(x.Name) {
					continue
				}
				switch x.Type.Kind {
				case "bool", "enum", "int", "duration":
					if _, listed := notSecretArgs[id]; listed {
						used[id] = true
					}
					continue
				}
				checked++
				if why, listed := notSecretArgs[id]; listed {
					used[id] = true
					if x.SecretText {
						t.Errorf("%s is marked secret-text and also listed as not a secret (%s)", id, why)
					}
					continue
				}
				if !x.SecretText {
					t.Errorf("%s looks like a secret and is not marked secret-text: mark it, or list it in notSecretArgs with a reason", id)
				}
			}
		}
	}
	for id := range notSecretArgs {
		if !used[id] {
			t.Errorf("notSecretArgs lists %s, which is no action argument that the name rule matches: remove it", id)
		}
	}
	// A positive control: the walk saw the arguments it should, so a walk that found nothing cannot pass.
	if marked < 10 || checked < 10 {
		t.Errorf("the walk saw %d marked and %d name-matched arguments: it is not reading the schema", marked, checked)
	}
}
