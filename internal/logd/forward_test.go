package logd_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/logd/logdtest"
)

// Forward reaches the named action; an action that isn't there, or a collector that refuses, is an
// error the caller sees (so it holds the entries and sends them again).
func TestClientForward(t *testing.T) {
	f := logdtest.Start(t)
	c := logd.NewClient(f.Path)
	defer c.Close()
	es := []logd.Entry{{Topic: "audit", Message: `{"seq":1}`, Fields: logd.Fields{{K: "seq", V: "1"}}}}
	if err := c.Forward(context.Background(), "col", es, false); err != nil {
		t.Fatal(err)
	}
	got := f.Forwards()
	if len(got) != 1 || got[0].Action != "col" || len(got[0].Entries) != 1 || got[0].Entries[0].Message != `{"seq":1}` {
		t.Fatalf("forwards: %+v", got)
	}
	if err := c.Forward(context.Background(), "nope", es, false); err == nil {
		t.Error("an action that isn't there took them")
	}
	f.RefuseForwards(true)
	if err := c.Forward(context.Background(), "col", es, false); err == nil {
		t.Error("a refusing logd took them")
	}
	f.RefuseForwards(false)
	if err := c.Forward(context.Background(), "col", es, false); err != nil {
		t.Errorf("after it came back: %v", err)
	}
	if n := len(f.Forwards()); n != 2 {
		t.Errorf("%d forwards taken, want 2", n)
	}
}
