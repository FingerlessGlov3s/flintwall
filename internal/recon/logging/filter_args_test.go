package logging

import (
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A query parameter /log can't read is a refusal that names it, never a read from the start; the control
// is the same parameter right (after=0 and a real severity read).
func TestFilterOfRefusesBadParameters(t *testing.T) {
	for _, q := range []map[string]string{{"after": "0"}, {"after": "17", "limit": "5", "severity": "warning"}, {"since": "2026-11-25T00:00:00Z"}} {
		if _, err := FilterOf(q); err != nil {
			t.Errorf("control %v: %v", q, err)
		}
	}
	for param, q := range map[string]map[string]string{"after": {"after": "x"}, "limit": {"limit": "0"}, "severity": {"severity": "loud"}, "since": {"since": "yesterday"}} {
		_, err := FilterOf(q)
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != param {
			t.Errorf("%s: %v", param, err)
		}
	}
}
