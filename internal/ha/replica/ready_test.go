package replica

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
)

// The heartbeat carries why a box is not ready to take over, and PeerReady says, for the
// other box's planned hand-over, why to wait. The controls are a ready peer with the same config, and
// a peer on an older build that says nothing.
func TestPeerReadyNamesWhyToWait(t *testing.T) {
	p := newBare(t, nil)
	notReady := "its connection-state copy has only just started"
	mk := func() *Replicator {
		return New(Options{Dir: t.TempDir(), Registry: p.b.reg, Identity: p.ib, Keys: testKeys(t), Source: p.b, Applier: p.b, Secrets: p.b,
			Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
			Local: func() Local { return Local{Role: "active", NotReady: notReady} }})
	}
	// The wire: the reason survives JSON.
	m := mk().hello()
	raw, _ := json.Marshal(m)
	var back Msg
	if err := json.Unmarshal(raw, &back); err != nil || back.NotReady != notReady {
		t.Fatalf("wire: %v %q", err, back.NotReady)
	}
	r := mk()
	same := sharedOf(p.b)
	r.receive(context.Background(), Msg{Type: "hello", Role: "standby", Hash: same, NotReady: notReady})
	if got := r.PeerReady(); !strings.Contains(got, "not ready") || !strings.Contains(got, notReady) {
		t.Errorf("a peer that is not ready: %q", got)
	}
	r2 := mk()
	r2.receive(context.Background(), Msg{Type: "hello", Role: "standby", Hash: "another config"})
	if got := r2.PeerReady(); !strings.Contains(got, "shared config is not the same") {
		t.Errorf("a peer with another config: %q", got)
	}
	// Controls: ready and in sync; and an older build, which says nothing of readiness.
	r3 := mk()
	r3.receive(context.Background(), Msg{Type: "hello", Role: "standby", Hash: same})
	if got := r3.PeerReady(); got != "" {
		t.Errorf("a ready peer with the same config: %q", got)
	}
	if got := mk().PeerReady(); got != "" {
		t.Errorf("a peer not heard from is the role machine's to refuse: %q", got)
	}
}

// A-4091: where the peer is the config primary on a newer schema, this box can never take its
// tree, and update-pair goes on while that tree is the one the precheck saw. The controls: a tree that
// has moved since, a peer on the same schema, and a pair never marked, each read false.
func TestPeerTreeUnchangedWhileTheNewerPrimaryHoldsStill(t *testing.T) {
	p := newBare(t, nil)
	mk := func() *Replicator {
		return New(Options{Dir: t.TempDir(), Registry: p.b.reg, Identity: p.ib, Keys: testKeys(t), Source: p.b, Applier: p.b, Secrets: p.b, Schema: 1,
			Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
			Local: func() Local { return Local{Role: "active"} }})
	}
	hello := func(seq, sch int) Msg {
		return Msg{Type: "hello", Role: "standby", ConfigRole: "primary", Hash: "newer form", Seq: seq, Schema: sch}
	}
	r := mk()
	r.receive(context.Background(), hello(5, 1))
	r.MarkAgreed()
	r.receive(context.Background(), hello(5, 2))
	ok, note := r.PeerTreeUnchanged()
	if !ok || !strings.Contains(note, "schema 2") || !strings.Contains(note, "revision 5") {
		t.Fatalf("the newer primary holding still: %v %q", ok, note)
	}
	r.receive(context.Background(), hello(6, 2))
	if ok, _ := r.PeerTreeUnchanged(); ok {
		t.Error("a tree that has moved since the precheck counts as unchanged")
	}
	same := mk()
	same.receive(context.Background(), hello(5, 1))
	same.MarkAgreed()
	if ok, _ := same.PeerTreeUnchanged(); ok {
		t.Error("a peer on the same schema counts: that is the ordinary compare's")
	}
	unmarked := mk()
	unmarked.receive(context.Background(), hello(5, 2))
	if ok, _ := unmarked.PeerTreeUnchanged(); ok {
		t.Error("a pair the precheck never saw counts")
	}
	sec := mk()
	sec.receive(context.Background(), Msg{Type: "hello", Role: "standby", ConfigRole: "secondary", Hash: "x", Seq: 5, Schema: 1})
	sec.MarkAgreed()
	sec.receive(context.Background(), Msg{Type: "hello", Role: "standby", ConfigRole: "secondary", Hash: "x", Seq: 5, Schema: 2})
	if ok, _ := sec.PeerTreeUnchanged(); ok {
		t.Error("a peer that is the config secondary counts: it applies the tree, and the ordinary compare covers it")
	}
}
