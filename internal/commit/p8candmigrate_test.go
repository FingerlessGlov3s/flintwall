package commit_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"flintwall.org/flintwall/internal/testbox"
)

// stagedChange is a candidate's stored change, with the keys in the order the engine writes them, so
// its digest is the one the engine works out.
type stagedChange struct {
	Path  string                     `json:"path"`
	ID    string                     `json:"id"`
	Op    string                     `json:"op"`
	Set   map[string]json.RawMessage `json:"set,omitempty"`
	Unset []string                   `json:"unset,omitempty"`
}

// writeStaged replaces a candidate's journal with a start record holding changes, as a build that wrote
// schema (0: a format 2 journal, which does not say) left it.
func writeStaged(t *testing.T, b *testbox.Box, id string, format, schemaVersion int, changes []stagedChange, edit ...stagedChange) {
	t.Helper()
	path := journalOf(b, id)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line struct {
		Record map[string]any `json:"record"`
	}
	if err := json.Unmarshal(data, &line); err != nil {
		t.Fatal(err)
	}
	var sum [sha256.Size]byte
	for _, c := range changes {
		raw, _ := json.Marshal(c)
		h := sha256.Sum256(raw)
		for i := range sum {
			sum[i] ^= h[i]
		}
	}
	rec := line.Record
	rec["format"], rec["changes"], rec["sum"] = format, changes, hex.EncodeToString(sum[:])
	delete(rec, "schema")
	if schemaVersion != 0 {
		rec["schema"] = schemaVersion
	}
	raw, _ := json.Marshal(rec)
	out, _ := json.Marshal(map[string]any{"check": checkOf(raw), "record": json.RawMessage(raw)})
	out = append(out, '\n')
	if len(edit) > 0 {
		// An edit after the start: the rows it changed (distinct from the start's), and the digest after it.
		for _, c := range edit {
			raw, _ := json.Marshal(c)
			h := sha256.Sum256(raw)
			for i := range sum {
				sum[i] ^= h[i]
			}
		}
		er := map[string]any{"kind": "edit", "base": rec["base"], "touched": rec["touched"], "rows": edit, "sum": hex.EncodeToString(sum[:])}
		raw, _ := json.Marshal(er)
		l, _ := json.Marshal(map[string]any{"check": checkOf(raw), "record": json.RawMessage(raw)})
		out = append(out, append(l, '\n')...)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A-3966, A-4072: an open candidate crosses a schema move. Staged under the old names and
// words, it is read as the new ones: the field renamed (a set value and an unset one), a word that
// became a switch, from a journal that says its schema and from one that does not (format 2). Controls:
// the same change under the old name in a journal that says it is this schema's is dropped (so the
// migration is what reads it), a journal of a newer schema is kept and not read, and a change that
// decodes as it is stays as it is.
func TestCandidateCrossesASchemaMove(t *testing.T) {
	const console, settings = "/system/console", "/system/settings"
	cases := []struct {
		name        string
		format, ver int
		changes     []stagedChange
		wantSerial  string // the candidate's serial after the load, "" for none
		wantSMT     string // (an unset of the old name that is not renamed would stop the candidate being read)
		kept        bool
		edit        []stagedChange // an edit record after the start, in the same schema
	}{
		{"schema 3, a field renamed", 3, 3, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial-enabled": json.RawMessage(`false`)}, Unset: []string{"display-enabled"}},
		}, "false", "", true, nil},
		{"schema 2, a word that became a switch", 3, 2, []stagedChange{
			{Path: settings, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"smt": json.RawMessage(`"off"`)}},
		}, "", "false", true, nil},
		{"schema 2, an edit after the start is migrated as the start is", 3, 2, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial-enabled": json.RawMessage(`false`)}},
		}, "false", "false", true, []stagedChange{
			{Path: settings, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"smt": json.RawMessage(`"off"`)}},
		}},
		{"format 2 does not say, and the old name is read through the tables", 2, 0, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial-enabled": json.RawMessage(`true`)}},
		}, "true", "", true, nil},
		{"format 2, two renamed fields set at once (the image's journal, OS test 59)", 2, 0, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial-enabled": json.RawMessage(`false`), "display-enabled": json.RawMessage(`true`)}},
		}, "false", "", true, nil},
		{"format 2, the change is in an edit record and the start holds none (a candidate the CLI made, OS test 59)", 2, 0, nil, "false", "", true, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial-enabled": json.RawMessage(`false`), "display-enabled": json.RawMessage(`true`)}},
		}},
		{"control: format 2 with the new name stays as it is", 2, 0, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial": json.RawMessage(`true`)}},
		}, "true", "", true, nil},
		{"control: this schema's journal with the old name is not read", 3, 4, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial-enabled": json.RawMessage(`false`)}},
		}, "", "", false, nil},
		{"control: a newer schema is kept, not read, not dropped", 3, 99, []stagedChange{
			{Path: console, ID: "singleton", Op: "update", Set: map[string]json.RawMessage{"serial": json.RawMessage(`false`)}},
		}, "", "", false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := testbox.New(t)
			root := testbox.Admin("root")
			c := b.Candidate(root)
			b.Restart()
			b.Engine.Close()
			writeStaged(t, b, c, tc.format, tc.ver, tc.changes, tc.edit...)
			b.Start()
			cfg, err := b.Engine.View(root, c)
			if !tc.kept {
				if err == nil {
					t.Fatal("the candidate was read")
				}
				_, statErr := os.Stat(journalOf(b, c))
				if tc.ver == 99 && statErr != nil {
					t.Error("a newer candidate was removed")
				}
				if tc.ver == 4 && statErr == nil {
					t.Error("an unreadable candidate was not set aside")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantSerial != "" {
				r, ok := cfg.Row(console, "singleton")
				if !ok || r.Get("serial").String() != tc.wantSerial {
					t.Errorf("serial: %v %v, want %s", ok, r, tc.wantSerial)
				}
				if r.Get("serial-enabled").String() != "" {
					t.Error("the old name is still there")
				}
			}
			if tc.wantSMT != "" {
				r, ok := cfg.Row(settings, "singleton")
				if !ok || r.Get("smt").String() != tc.wantSMT {
					t.Errorf("smt: %v %v, want %s", ok, r, tc.wantSMT)
				}
			}
			// It was rewritten as this build's journal: the next start reads it as it is.
			b.Restart()
			if _, err := b.Engine.View(root, c); err != nil {
				t.Errorf("after the rewrite and a restart: %v", err)
			}
		})
	}
}
