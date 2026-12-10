package store

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// StoredSnapshotSize is the length the readers see when they read a record back.
func TestStoredSnapshotSizeIsWhatTheLogHolds(t *testing.T) {
	rows := map[string]any{}
	for i := 0; i < 50; i++ {
		rows[fmt.Sprintf("k%d", i)] = map[string]any{"a": []int{1, 2, 3}, "b": "x"}
	}
	snap, err := json.MarshalIndent(map[string]any{"schema-version": 2, "objects": rows}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	l, err := OpenLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(&Record{Time: time.Now().UTC(), Author: "t", Source: "t", Diff: json.RawMessage("[]"), Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	got, err := l.Record(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Snapshot) != StoredSnapshotSize(snap) {
		t.Errorf("the record holds %d bytes, StoredSnapshotSize says %d (alone %d)", len(got.Snapshot), StoredSnapshotSize(snap), len(snap))
	}
	if len(got.Snapshot) <= len(snap) {
		t.Errorf("the control: the stored form should be larger than the snapshot alone")
	}
}
