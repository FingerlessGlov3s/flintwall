package main

import (
	"os"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/trust"
)

// Round 9: a second trust-key of the same key failed, "already trusted, from operator".
func TestTrustKeyAgain(t *testing.T) {
	k, pub := labKey(t)
	file, _ := os.ReadFile(pub)
	keys1, err := parseTrustKey([]string{string(file), "-channels", "testing", "-index", "-name", "lab"})
	if err != nil {
		t.Fatal(err)
	}
	list, msg, changed, err := mergeOperatorKey(nil, trust.New(nil), keys1[0])
	if err != nil || !changed || len(list) != 1 || !strings.HasPrefix(msg, "trusted ") {
		t.Fatalf("first: %v %q %v", err, msg, changed)
	}
	// Run again, with the set as the box loads it, the operator key in it.
	set := trust.New(nil)
	_ = set.AddOperator(list)
	list2, msg, changed, err := mergeOperatorKey(list, set, keys1[0])
	if err != nil || changed || len(list2) != 1 || !strings.HasPrefix(msg, "already trusted") {
		t.Errorf("again: %v %q %v", err, msg, changed)
	}
	// Other settings replace the old.
	keys2, _ := parseTrustKey([]string{string(file), "-channels", "testing,stable"})
	list3, _, changed, err := mergeOperatorKey(list, set, keys2[0])
	if err != nil || !changed || len(list3) != 1 || strings.Join(list3[0].Channels, ",") != "testing,stable" {
		t.Errorf("changed settings: %v %+v", err, list3)
	}
	// A project key can't become an operator key.
	proj := trust.New([]trust.Key{{Public: k.Public(), Roles: []string{trust.RoleImage}, Channels: []string{"testing"}, Source: "image"}})
	if _, _, _, err := mergeOperatorKey(nil, proj, keys1[0]); err == nil {
		t.Error("a project key was taken as an operator key")
	}
}
