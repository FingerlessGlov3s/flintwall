//go:build schematest

package replica

import (
	"context"
	"encoding/json"
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/schema"
)

// Under a schematest build, with FLINTWALL_SCHEMA_VERSION=2, this box reads schema 2 and a primary on
// schema 1 sends a document stamped 1: the decode migrates it forward with the registry's migration,
// and the tree is applied (A-1398). Run: FLINTWALL_SCHEMA_VERSION=2 go test -tags schematest.
func TestOlderTreeIsMigratedForward(t *testing.T) {
	if schema.Version != 2 {
		t.Skip("run with FLINTWALL_SCHEMA_VERSION=2")
	}
	p := newPair(t, good, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	_, c := rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}).Config(t)
	doc, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	// The sender's document says schema 1: rewrite the stamp the build wrote.
	var m map[string]json.RawMessage
	_ = json.Unmarshal(doc, &m)
	m["schema-version"] = json.RawMessage("1")
	old, _ := json.Marshal(m)
	before := schema.MigrationsApplied.Load()
	ack := p.rb.apply(context.Background(), Msg{Type: "commit", Epoch: 1, Seq: 9, Hash: "x", Schema: 1, Shared: old, Author: "replica", Message: "from schema 1"})
	if !ack.OK {
		t.Fatalf("the older tree was refused: %s", ack.Error)
	}
	if schema.MigrationsApplied.Load() != before+1 {
		t.Error("the tree was applied without the migration running")
	}
	// A tree stamped 2 given to a box that reads 1 is E-HA-52 (the other rule), here by message.
	p.rb.o.Schema = 1
	ack = p.rb.apply(context.Background(), Msg{Type: "commit", Epoch: 1, Seq: 10, Hash: "y", Schema: 2, Shared: doc, Author: "replica"})
	if ack.OK || ack.Error == "" {
		t.Errorf("a newer tree was taken: %+v", ack)
	}
}
