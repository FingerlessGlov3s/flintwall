package dhcp

import (
	"io"
	"log/slog"
	"testing"

	"flintwall.org/flintwall/internal/wan"
)

// A-4015: the reader of the kernel's prefixes that is given to the subsystem reaches the clients, which
// use it for the check on a delegation and the alarm for an advertised prefix. Found in the lab: the option was
// never passed on, so both read nothing. The control is a subsystem with no reader, which has none.
func TestTheKernelReaderGivenToTheSubsystemReachesTheClients(t *testing.T) {
	for _, with := range []bool{true, false} {
		dir := t.TempDir()
		o := Options{Root: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Paths: Paths{RunDir: dir + "/run"}, Proc: runProc{dir: dir}}
		called := false
		if with {
			o.Kernel = func() ([]KernelPrefix, error) { called = true; return nil, nil }
		}
		reg := effective(t, nil).Registry
		s, err := New(wan.New(reg, o.Log, nil), o)
		if err != nil {
			t.Fatal(err)
		}
		s.Clients.mu.Lock()
		k := s.Clients.kernel
		s.Clients.mu.Unlock()
		if (k != nil) != with {
			t.Fatalf("with a reader %v: the clients have one %v", with, k != nil)
		}
		if with {
			k()
			if !called {
				t.Error("the clients' reader is not the one given")
			}
		}
	}
}
