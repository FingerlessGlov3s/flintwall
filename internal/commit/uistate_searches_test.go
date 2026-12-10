package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The Firewall and Log windows' named searches are one user's own, in ui-state's searches (A-4283): kept as given,
// in order, read back by that user only, and an entry past its length refused. The control: the same write of a
// field ui-state does not have is refused, so the test reads the field it claims to.
func TestUIStateKeepsNamedSearches(t *testing.T) {
	b := testbox.New(t)
	uiUsers(t, b, "alice", "bob")
	alice, bob := testbox.Admin("alice"), testbox.Admin("bob")
	want := []any{`firewall:Blocked from IoT={"query":"zone:IOT>* action:drop","range":"last:1h","tab":"log"}`, `log:PPP drops={"topic":["ppp"]}`, `firewall:v6={"query":"src:2001:db8::/32"}`}
	if _, err := b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"searches": want}); err != nil {
		t.Fatal(err)
	}
	row, _ := b.Engine.Personal(alice, system.UIStatePath)
	var got []string
	for _, v := range row.Get("searches").Items() {
		got = append(got, v.Str())
	}
	if len(got) != len(want) || got[0] != want[0] || got[2] != want[2] {
		t.Errorf("alice's searches read back as %q", got)
	}
	if other, _ := b.Engine.Personal(bob, system.UIStatePath); len(other.Get("searches").Items()) != 0 {
		t.Errorf("bob reads alice's searches: %v", other.Get("searches").Items())
	}
	if _, err := b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"searches": []any{"firewall:long=" + strings.Repeat("x", 4096)}}); err == nil {
		t.Error("a search longer than an entry holds was kept")
	}
	if _, err := b.Engine.SetPersonal(alice, system.UIStatePath, map[string]any{"saved-searches": want}); err == nil {
		t.Error("control: a field ui-state does not have was accepted")
	}
}
