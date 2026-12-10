package update

import (
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/update/sign"
)

// A caller's wrong argument is a 400 that names it, and a state the caller can change is a 409; a
// valid call is neither (the control of each).
func TestActionRefusalsAreTyped(t *testing.T) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	for _, c := range []struct {
		what string
		name string
		args map[string]any
		arg  string
		code string
	}{
		{"a staged file name that is not one", "verify", map[string]any{"file": "../x"}, "file", "E-UPDATE-2"},
		{"a staged file that is not there", "verify", map[string]any{"file": "none.fwi"}, "file", "E-UPDATE-4"},
		{"an id that is not a key id", "distrust-key", map[string]any{"id": "zz"}, "id", "E-UPDATE-6"},
		{"a key that is not a key", "trust-key", map[string]any{"key": "nope"}, "key", "E-UPDATE-KEY"},
		{"a channel that is not one", "trust-key", map[string]any{"key": k.Public().String(), "channels": "beta"}, "channels", "E-UPDATE-KEY"},
		{"a name to remove that is not a name", "remove-staged", map[string]any{"name": "a/b"}, "name", "E-UPDATE-13"},
		{"an ack that is not a name", "install", map[string]any{"ack": "NOT A NAME"}, "ack", "E-UPDATE-3"},
		{"a time that is not a time", "install", map[string]any{"at": "tomorrowish", "file": "r.fwi"}, "at", "E-UPDATE-7"},
		{"a retry of a version that is not a name", "retry", map[string]any{"be": "x y"}, "be", "E-UPDATE-9"},
	} {
		_, err := e.action(c.name, c.args)
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != c.arg || ae.Code != c.code {
			t.Errorf("%s: %v (%#v)", c.what, err, ae)
		}
	}
	// Nothing to retry is the box's state, not the caller's argument.
	_, err := e.action("retry", nil)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-UPDATE-STATE" {
		t.Errorf("retry with nothing failed: %v", err)
	}
	// The control: a valid key id is not refused as an argument.
	_, err = e.action("distrust-key", map[string]any{"id": "0123456789ABCDEF"})
	var ae *recon.ArgError
	if errors.As(err, &ae) {
		t.Errorf("a valid key id was refused as an argument: %v", err)
	}
}
