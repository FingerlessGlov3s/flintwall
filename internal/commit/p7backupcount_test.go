package commit_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// A-4075: a restored backup is held to the bytes the box reads, as its stored config is,
// and to no count of values: a config of long lists of short values commits, is backed up and must restore
// (the count that was here refused the box's own file). Controls: the box's own file restores, with the count
// lowered under what it holds; a file padded past the byte bound is refused for its bytes; one padded to
// just under it gets past the bound (and is refused for the unknown key it was padded with, which shows the
// bound is not what stopped it).
func TestARestoredBackupIsHeldToBytesNotACount(t *testing.T) {
	oldCount, oldBytes := schema.MaxDecodeValues, schema.MaxStoredConfigBytes
	schema.MaxDecodeValues = 300
	t.Cleanup(func() { schema.MaxDecodeValues, schema.MaxStoredConfigBytes = oldCount, oldBytes })

	b := testbox.New(t)
	root := testbox.Admin("root")
	c := b.Candidate(root)
	for i := 0; i < 400; i++ {
		b.Add(root, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("l%d", i), "alias": "x"})
	}
	b.MustApply(root, c)
	data, _, err := b.Engine.MakeBackup(root, bakPass, true)
	if err != nil {
		t.Fatal(err)
	}
	_, own, err := backup.Open(data, bakPass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema.DecodeStrictObject(own.Config); err == nil {
		t.Fatal("setup: the box's own config is not over the count, so the test shows nothing")
	}
	schema.MaxStoredConfigBytes = 3 * len(own.Config)
	padded := func(n int) []byte {
		h, p, err := backup.Open(data, bakPass)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(p.Config, &doc); err != nil {
			t.Fatal(err)
		}
		doc["padding"] = json.RawMessage("[" + strings.Repeat("0,", n-1) + "0]")
		if p.Config, err = json.Marshal(doc); err != nil {
			t.Fatal(err)
		}
		out, err := backup.Seal(h, p, bakPass)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	restore := func(file []byte) error {
		c := b.Candidate(root)
		_, err := b.Engine.RestoreBackup(root, c, bytes.NewReader(file), bakPass, false)
		return err
	}
	if err := restore(data); err != nil {
		t.Fatalf("the box's own file, over the count: %v", err)
	}
	err = restore(padded(500))
	if err == nil || strings.Contains(err.Error(), "bytes this box reads") {
		t.Errorf("a file under the byte bound: %v", err)
	}
	err = restore(padded(50000))
	if err == nil || !strings.Contains(err.Error(), "bytes this box reads") {
		t.Errorf("a file over the byte bound was not refused for its bytes: %v", err)
	}
}
