package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/update"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The boot environment collection is a view, and the CLI's generic remove refuses a view's rows
// (DELETE is not supported there). Its own remove action must still be reachable by the same word:
// found on a real box, where `remove fw-1.1.0` answered "DELETE isn't supported here".
func TestBootEnvironmentRemoveReachesItsAction(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	fw := func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "status":
			return []byte(`{"version":"1.1.0","state":"idle","boot-environments":[` +
				`{"Name":"fw-1.1.0","Version":"1.1.0","Running":true,"Default":true,"State":"committed"},` +
				`{"Name":"fw-1.0.0","Version":"1.0.0","State":"committed"}]}`), nil, nil
		case "be":
			return []byte("destroyed " + args[2] + "\n"), nil, nil
		}
		return nil, nil, errors.New("unexpected " + args[0])
	}
	sub := update.New(update.Options{FWUpdate: "fw-update", Dir: t.TempDir(), Staging: t.TempDir(), Exec: fw})
	stub := func(path string) *schema.Object {
		return &schema.Object{Path: path, Title: "Stub", Kind: schema.Collection, Key: "name", Help: "x",
			Fields: []schema.Field{{Name: "name", Type: schema.String(64), Required: true, Impact: schema.Live, Help: "x"}}}
	}
	objs := append(system.UpdateObjects(), stub(system.BackupTargetPath), stub("/routing/check"), stub("/system/certificate"))
	f := newFixtureWith(t, testbox.With{Objects: objs, Subsystems: []recon.Subsystem{sub}})
	var out, errb bytes.Buffer
	c, err := New(Options{Socket: f.sock, Stdout: &out, Stderr: &errb})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The control: the running version is refused by the action's own rule, so the word reached the action.
	if err := c.Run("/system/update/boot-environment remove fw-1.1.0"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("the running version: %v", err)
	}
	if err := c.Run("/system/update/boot-environment remove fw-1.0.0"); err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	found := false
	for _, c := range calls {
		if c == "be remove fw-1.0.0" {
			found = true
		}
		if c == "be remove fw-1.1.0" {
			t.Error("the running version was removed")
		}
	}
	if !found {
		t.Errorf("fw-update was not asked to remove fw-1.0.0: %v", calls)
	}
}
