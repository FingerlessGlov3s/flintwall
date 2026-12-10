//go:build linux

package ppp

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"os"
	"path/filepath"
	"testing"
)

// A box that booted without a PPP client has no /dev/ppp until ppp_generic is loaded, and pppd does not load
// it (A-3881). Missing node: the module is loaded once; control: a node that is there loads nothing.
func TestEnsureDevPPPLoadsTheDriverOnlyWhenTheNodeIsMissing(t *testing.T) {
	oldDev, oldLoad := devPPP, loadModule
	t.Cleanup(func() { devPPP, loadModule = oldDev, oldLoad })
	var loaded []string
	loadModule = func(name string) error { loaded = append(loaded, name); return nil }

	devPPP = filepath.Join(t.TempDir(), "ppp")
	if err := ensureDevPPP(); err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0] != "ppp_generic" {
		t.Fatalf("the node is missing: loaded %v, want [ppp_generic]", loaded)
	}

	loaded = nil
	if err := os.WriteFile(devPPP, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureDevPPP(); err != nil || len(loaded) != 0 {
		t.Fatalf("control: the node is there: err %v, loaded %v", err, loaded)
	}
}

// A failed load of the driver is logged by Start, once for each attempt, with its error. The
// control is a node that is there, which logs nothing.
func TestStartLogsAFailedDriverLoad(t *testing.T) {
	oldDev, oldLoad := devPPP, loadModule
	t.Cleanup(func() { devPPP, loadModule = oldDev, oldLoad })
	loadModule = func(string) error { return errors.New("modprobe: not permitted") }
	var buf bytes.Buffer
	o := newOS(slog.New(slog.NewTextHandler(&buf, nil)))
	missing := filepath.Join(t.TempDir(), "nopppd")
	devPPP = filepath.Join(t.TempDir(), "ppp")
	o.Start(missing, nil, nil, nil)
	if n := strings.Count(buf.String(), "ppp_generic"); n != 1 || !strings.Contains(buf.String(), "not permitted") {
		t.Errorf("the log has %d lines about the load: %q", n, buf.String())
	}
	buf.Reset()
	if err := os.WriteFile(devPPP, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	o.Start(missing, nil, nil, nil)
	if buf.Len() != 0 {
		t.Errorf("the control logged: %q", buf.String())
	}
}
