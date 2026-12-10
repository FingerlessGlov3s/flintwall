package commit_test

import (
	"fmt"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/supportbundle"
	"flintwall.org/flintwall/internal/testbox"
)

// A-1503: the bundle needs read on every path (E-HEALTH-3). The control is an actor with every path
// readable, who gets a bundle that holds the config and the alarms and no secret.
func TestSupportBundleNeedsReadOnEveryPath(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}}, func(o *commit.Options) {
		o.SupportSources = func(context.Context) []supportbundle.Source {
			return []supportbundle.Source{
				{Name: "commands/extra.txt", Fn: func(context.Context) ([]byte, error) { return []byte("extra"), nil }},
				{Name: "logs/connection-log.json", Fn: func(context.Context) ([]byte, error) { return []byte("198.51.100.7"), nil }},
			}
		}
	})
	ctx := context.Background()
	admin := testbox.Admin("alice")
	res, err := b.Engine.RunAction(ctx, admin, system.HealthPath, "", "support-bundle", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := res["stored-at"].(string)
	data, rerr := os.ReadFile(f)
	if rerr != nil {
		t.Fatal(rerr)
	}
	files, err := supportbundle.Read(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MANIFEST", "config.txt", "alarms.json", "alarm-history.json", "audit.json", "commands/extra.txt", "status/system/health/settings.json"} {
		if _, ok := files[want]; !ok {
			t.Errorf("%s is missing", want)
		}
	}
	// The connection log is left out, and so is the secret store's status, which the shared test box
	// registers: each is skipped, named in the manifest, and not in the files.
	for _, name := range []string{"logs/connection-log.json", "status/system/secret.json"} {
		if _, ok := files[name]; ok || !strings.Contains(string(files["MANIFEST"]), name+"	skipped	never part of a bundle") {
			t.Errorf("%s should be left out and said so: %v %s", name, res, files["MANIFEST"])
		}
	}
	if res["left-out"] != 2 {
		t.Errorf("left out: %v", res["left-out"])
	}
	// A reader who cannot read one path gets E-HEALTH-3, and no file.
	reader := testbox.Admin("bob")
	reader.Allow = func(path, perm string) bool { return path != "/system/health/history" }
	before, _ := os.ReadDir(filepath.Dir(f))
	_, err = b.Engine.RunAction(ctx, reader, system.HealthPath, "", "support-bundle", nil)
	var ce *commit.Error
	if err == nil || !errors.As(err, &ce) || len(ce.Problems) != 1 || ce.Problems[0].Code != "E-HEALTH-3" {
		t.Fatalf("%v", err)
	}
	// The refusal leaves a trace, and so does the bundle that was made (the control).
	entries, _ := b.Engine.AuditEntries(admin, 0, 0)
	var denied, ok int
	for _, en := range entries {
		if en.Event == "support.bundle" && en.Result == "denied" {
			denied++
		}
		if en.Event == "support.bundle" && en.Result == "ok" {
			ok++
		}
	}
	if denied != 1 || ok != 1 {
		t.Errorf("audit: %d denied, %d ok", denied, ok)
	}
	after, _ := os.ReadDir(filepath.Dir(f))
	if len(after) != len(before) {
		t.Error("a refused bundle left a file")
	}
}

// deliver=inline returns the bundle in the answer, and it is the bytes of the file on the box. Without
// it there is no data (the control).
func TestSupportBundleInline(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}})
	ctx := context.Background()
	admin := testbox.Admin("alice")
	// The bundle is a file to fetch, whether or not inline is asked for, and never in the answer.
	for _, args := range []map[string]any{nil, {"deliver": "inline"}} {
		res, err := b.Engine.RunAction(ctx, admin, system.HealthPath, "", "support-bundle", args)
		if err != nil {
			t.Fatal(err)
		}
		if _, has := res["data"]; has {
			t.Error("the bytes are in the answer")
		}
		raw := fetchFile(t, b.Engine, admin, res)
		file, ferr := os.ReadFile(res["stored-at"].(string))
		if ferr != nil || !bytes.Equal(raw, file) || len(raw) == 0 {
			t.Errorf("the fetched bundle is not the file on the box: %v %d vs %d", ferr, len(raw), len(file))
		}
		sum := sha256.Sum256(raw)
		if info := res["file"].(map[string]any); hex.EncodeToString(sum[:]) != info["sha256"] || info["size"] != int64(len(raw)) {
			t.Errorf("the answer's hash and size are not those of the bundle: %v", info)
		}
	}
}

// A shell command is on the audit record as typed (A-1000), and a command line is where an
// operator may have typed a password or a key. The bundle's copy of the audit log keeps the entry,
// its run id and who ran it, and leaves the command text out, and the manifest says so. The control
// is another entry's detail, which stays.
func TestSupportBundleLeavesShellCommandTextOut(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}})
	for _, en := range []store.AuditEntry{
		{Event: "shell.command", User: "alice", Via: "cli", Result: "started", Detail: `run 01RUN: "mysql -u root -phunter2-marker"`},
		{Event: "shell.unaudited", User: "alice", Via: "cli", Result: "unaudited", Detail: `run 01RUN2: "echo hunter2-marker-two"`},
		{Event: "config.note", User: "alice", Via: "cli", Result: "success", Detail: "kept-detail-marker"},
	} {
		if err := commit.AppendAuditForTest(b.Engine, en); err != nil {
			t.Fatal(err)
		}
	}
	res, err := b.Engine.RunAction(context.Background(), testbox.Admin("alice"), system.HealthPath, "", "support-bundle", nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(res["stored-at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	files, err := supportbundle.Read(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	audit := string(files["audit.json"])
	if strings.Contains(audit, "hunter2") {
		t.Errorf("the bundle holds a shell command's text: %s", audit)
	}
	for _, want := range []string{"kept-detail-marker", "shell.command", "shell.unaudited", "01RUN"} {
		if !strings.Contains(audit, want) {
			t.Errorf("the bundle's audit log lost %q", want)
		}
	}
	if !strings.Contains(string(files["MANIFEST"]), "audit.json") || !strings.Contains(string(files["MANIFEST"]), "text of shell commands") {
		t.Errorf("the manifest doesn't say the commands were left out: %s", files["MANIFEST"])
	}
}

// A bundle's copy of the audit log is the newest entries, which is what a fault leaves,
// not the oldest. The control is the last entry being there with the first one cut.
func TestSupportBundleHoldsTheNewestAuditEntries(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}})
	const n = 5200
	for i := 0; i < n; i++ {
		en := store.AuditEntry{Event: "config.note", User: "alice", Via: "cli", Result: "success", Detail: fmt.Sprintf("marker-%05d-end", i)}
		if err := commit.AppendAuditForTest(b.Engine, en); err != nil {
			t.Fatal(err)
		}
	}
	res, err := b.Engine.RunAction(context.Background(), testbox.Admin("alice"), system.HealthPath, "", "support-bundle", nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(res["stored-at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	files, err := supportbundle.Read(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	audit := string(files["audit.json"])
	if !strings.Contains(audit, fmt.Sprintf("marker-%05d-end", n-1)) {
		t.Error("the newest entry is not in the bundle")
	}
	if strings.Contains(audit, "marker-00000-end") {
		t.Error("the oldest entry is in a bundle that holds 5,000")
	}
}
