package commit

import (
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// argAsked says whether an argument a permission depends on is set, or may be (A-3152): a value that is not plainly "no" asks for the permission, so a form of "yes" the check does not know is not a way round it.
func argAsked(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "", "no", "false", "off", "0":
			return false
		}
	}
	return true
}

// needAsked says whether an Also entry that names an argument applies to a call (A-3921). It follows what
// the action does with the argument. A switch (a bool) asks when it is on, as argAsked reads it. Any other
// argument, such as a passphrase that makes the action export a key, asks when it is given at all, with
// whatever value: the words no, off, 0 and false are a passphrase there, not a switch.
func needAsked(decl schema.Action, n schema.Need, args map[string]any) bool {
	v, given := args[n.When]
	for _, f := range decl.Args {
		if f.Name == n.When && f.Type != nil && f.Type.Kind() != "bool" {
			return given && v != nil
		}
	}
	return argAsked(v)
}
