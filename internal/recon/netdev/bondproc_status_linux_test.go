package netdev

import (
	"errors"
	"testing"
)

// A failed read of an 802.3ad bond's /proc file is an error on the row, not an empty list of
// churn states. Controls: the same read succeeding gives the states; a bond in another mode has no
// need of the file and its failed read is no error.
func TestABondProcReadFailureIsTheRowsProblem(t *testing.T) {
	old := bondProcReader
	t.Cleanup(func() { bondProcReader = old })
	links := map[string]LinkInfo{
		"bond0": {Index: 1, Name: "bond0", Kind: "bond", Data: map[uint16][]byte{iflaBondMode: {4}}},
		"eth1":  {Index: 2, Name: "eth1", Master: "bond0", Slave: map[uint16][]byte{}},
	}
	good := bondProc{Churn: map[string][2]string{"eth1": {"none", "monitoring"}}, PartnerPriority: 200, HasPartner: true}
	bondProcReader = func(string) (bondProc, error) { return good, nil }
	out := map[string]any{}
	if err := bondStatus(out, links["bond0"], links); err != nil {
		t.Fatalf("control: a good read is an error: %v", err)
	}
	if c, _ := out["member-churn-state"].([]string); len(c) != 1 || c[0] != "eth1=actor none, partner monitoring" {
		t.Errorf("churn = %v", out["member-churn-state"])
	}
	bondProcReader = func(string) (bondProc, error) { return bondProc{Churn: map[string][2]string{}}, errors.New("no such file") }
	if err := bondStatus(map[string]any{}, links["bond0"], links); err == nil {
		t.Error("a failed read of an 802.3ad bond's state is taken as nothing there")
	}
	ab := links["bond0"]
	ab.Data = map[uint16][]byte{iflaBondMode: {1}}
	if err := bondStatus(map[string]any{}, ab, links); err != nil {
		t.Errorf("an active-backup bond fails on a file it does not need: %v", err)
	}
}
