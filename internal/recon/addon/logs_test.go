package addon

import (
	"context"
	"testing"
)

// The logs action asks /log for the addon's own lines alone, by its object, bounded, and gives
// the last id to follow from. The control is another addon's name, which asks for its own.
func TestLogsAreTheAddonsOwn(t *testing.T) {
	var got []map[string]string
	s := New(Options{Logs: func(_ context.Context, q map[string]string) ([]map[string]any, error) {
		got = append(got, q)
		return []map[string]any{{"id": "7", "message": "hello"}, {"id": "9", "message": "again"}}, nil
	}})
	out, err := s.logs(context.Background(), "ddns", map[string]any{"lines": float64(5000), "after": "3"})
	if err != nil {
		t.Fatal(err)
	}
	q := got[0]
	if q["topic"] != "addon" || q["object"] != "addon:ddns" || q["limit"] != "1000" || q["after"] != "3" {
		t.Errorf("query %v", q)
	}
	if out["last"] != "9" {
		t.Errorf("last %v", out["last"])
	}
	s.logs(context.Background(), "vpn-manager", nil)
	if got[1]["object"] != "addon:vpn-manager" || got[1]["limit"] != "100" {
		t.Errorf("query %v", got[1])
	}
	if _, err := s.logs(context.Background(), "", nil); err == nil {
		t.Error("no name")
	}
}
