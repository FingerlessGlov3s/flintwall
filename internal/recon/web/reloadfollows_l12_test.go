package web

import (
	"os"
	"path/filepath"
	"testing"

	webproc "flintwall.org/flintwall/internal/web"
)

// A-5492: after a reboot the web service was reloaded and logged as drift when an address
// came in after the start, as the names and addresses it answers for are the core's to give. With its
// files as the core last wrote them, a reload follows what it is given (here a new address in its hosts,
// IPv4 and IPv6). The control: a settings file changed on disk (by hand) is still drift.
func TestAReloadForWhatTheWebServiceIsGivenIsNotDrift(t *testing.T) {
	r := newRig(t)
	d := r.desired(r.certA)
	ops := r.s.Plan(d, Actual{})
	if err := r.s.Apply(t.Context(), ops); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"192.0.2.77", "2001:db8::77"} {
		moved := d
		moved.Settings.Hosts = append(append([]string(nil), d.Settings.Hosts...), addr)
		a, _ := r.s.Actual(t.Context())
		ops = r.s.Plan(moved, a)
		if len(ops) != 1 || ops[0].Kind != "reload" || ops[0].Follows == "" {
			t.Fatalf("%s: a new address in its hosts: %+v, want one reload that follows", addr, ops)
		}
		if err := r.s.Apply(t.Context(), ops); err != nil {
			t.Fatal(err)
		}
		d = moved
	}
	// The control: the file changed on disk, the desired settings as before.
	f := filepath.Join(r.dir, webproc.SettingsFile)
	os.Chmod(f, 0o600)
	if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := r.s.Actual(t.Context())
	ops = r.s.Plan(d, a)
	if len(ops) != 1 || ops[0].Kind != "reload" || ops[0].Follows != "" {
		t.Errorf("a settings file changed by hand: %+v, want one reload, said as drift", ops)
	}
}
