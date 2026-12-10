package commit_test

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/tool"
	"flintwall.org/flintwall/internal/testbox"
)

// The diagnostic tools, the bandwidth server among them, need the tools permission, and nothing else (A-308, A-520): a user with commit and
// no tools is refused, one with tools and no commit gets through to the subsystem, which this test
// has none of, and an administrator is the control.
func TestToolsNeedTheToolsPermission(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	perm := func(err error) bool {
		var ce *commit.Error
		return errors.As(err, &ce) && len(ce.Problems) > 0 && ce.Problems[0].Code == "E-PERM"
	}
	committer := commit.Actor{User: "carol", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true}}
	tooler := commit.Actor{User: "tim", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermTools: true}}
	if len(tool.Paths) != 6 {
		t.Fatalf("six tools were expected, each checked here: %v", tool.Paths)
	}
	for _, path := range tool.Paths {
		args := map[string]any{"address": "192.0.2.1"}
		switch path {
		case tool.ServerPath:
			args = map[string]any{"port": 5201}
		case tool.WolPath:
			args = map[string]any{"mac": "02:00:00:00:00:01", "interface": "nosuch0"}
		case tool.LookupPath:
			args = map[string]any{"name": "example.test"}
		}
		if _, err := e.RunAction(ctx, committer, path, "", "run", args); !perm(err) {
			t.Errorf("%s by a user with commit and no tools: %v", path, err)
		}
		if _, err := e.RunAction(ctx, tooler, path, "", "run", args); err == nil || perm(err) {
			t.Errorf("%s by a user with tools should reach the subsystem: %v", path, err)
		}
		if _, err := e.RunAction(ctx, testbox.Admin("root"), path, "", "run", args); err == nil || perm(err) {
			t.Errorf("%s by an administrator should reach the subsystem: %v", path, err)
		}
	}
}

// The bandwidth server's start is audited as it happens, with its port and source, as it opens a port
// for as long as it runs (A-520). The control: ping's run, which opens nothing, has no such entry.
func TestBandwidthServerStartIsAudited(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&tool.Ping, &tool.BandwidthServer}})
	starts := func() []string {
		var out []string
		for _, en := range b.Audit() {
			if en.Event == "tool.server.start" {
				out = append(out, en.Detail)
			}
		}
		return out
	}
	b.Engine.RunAction(context.Background(), testbox.Admin("root"), tool.PingPath, "", "run", map[string]any{"address": "192.0.2.1"})
	if got := starts(); len(got) != 0 {
		t.Fatalf("ping is not a server: %v", got)
	}
	b.Engine.RunAction(context.Background(), testbox.Admin("root"), tool.ServerPath, "", "run", map[string]any{"port": 5201, "source": "2001:db8::10"})
	if got := starts(); len(got) != 1 || got[0] != "port 5201 from 2001:db8::10" {
		t.Errorf("the server's start should be audited with its port and source: %v", got)
	}
}

// A capture or a flow view needs the capture permission and no other (A-1535): tools doesn't give it,
// capture doesn't give tools, and the read group has neither. Listing and downloading read the path,
// while running, stopping and deleting write it, which a group's path rules can tell apart.
func TestCaptureToolsNeedTheCapturePermission(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	perm := func(err error) bool {
		var ce *commit.Error
		return errors.As(err, &ce) && len(ce.Problems) > 0 && ce.Problems[0].Code == "E-PERM"
	}
	tooler := commit.Actor{User: "tim", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermTools: true, commit.PermCommit: true}}
	capture := commit.Actor{User: "sam", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermCapture: true}}
	reader := commit.Actor{User: "rae", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}}
	if len(tool.CapturePaths) != 2 {
		t.Fatalf("two tools were expected, each checked here: %v", tool.CapturePaths)
	}
	for _, path := range tool.CapturePaths {
		if reg.Object(path) == nil {
			t.Fatalf("%s isn't in the schema", path)
		}
		args := map[string]any{"interface": "eth0"}
		for name, a := range map[string]commit.Actor{"tools and commit": tooler, "read": reader} {
			if _, err := e.RunAction(ctx, a, path, "", "run", args); !perm(err) {
				t.Errorf("%s by %s: %v", path, name, err)
			}
		}
		// The control: capture reaches the subsystem, which this test has none of, and so does an administrator.
		if _, err := e.RunAction(ctx, capture, path, "", "run", args); err == nil || perm(err) {
			t.Errorf("%s by a user with capture should reach the subsystem: %v", path, err)
		}
		if _, err := e.RunAction(ctx, testbox.Admin("root"), path, "", "run", args); err == nil || perm(err) {
			t.Errorf("%s by an administrator should reach the subsystem: %v", path, err)
		}
		// And capture alone doesn't open the tools that send.
		if _, err := e.RunAction(ctx, capture, tool.PingPath, "", "run", map[string]any{"address": "192.0.2.1"}); !perm(err) {
			t.Errorf("ping by a user with capture and no tools: %v", err)
		}
	}
	// A group that may read the capture's path and not write it: list and download get through, run,
	// stop and delete don't.
	readOnly := capture
	readOnly.Allow = func(path, verb string) bool { return verb == "read" }
	for _, c := range []struct {
		name string
		args map[string]any
		ok   bool
	}{{"list", nil, true}, {"download", map[string]any{"name": "x"}, true}, {"run", map[string]any{"interface": "eth0"}, false},
		{"stop", nil, false}, {"delete", map[string]any{"name": "x"}, false}} {
		_, err := e.RunAction(ctx, readOnly, tool.CapturePath, "", c.name, c.args)
		if c.ok == perm(err) {
			t.Errorf("%s with read on the path only: %v", c.name, err)
		}
	}
}
