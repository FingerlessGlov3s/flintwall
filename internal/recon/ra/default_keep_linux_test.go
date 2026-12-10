//go:build linux

package ra

import (
	"errors"
	"strings"
	"testing"
)

// A failed read of the routing table keeps the last answer: "no default route" is
// only for a read that worked and found none.
func TestDefault6FailedReadKeepsLastAnswer(t *testing.T) {
	orig := readDefault6
	defer func() { readDefault6 = orig }()
	const table = 7771
	readDefault6 = func(uint32) (bool, string, error) { return true, "via fe80::1 dev lan0", nil }
	if has, _ := default6(table); !has {
		t.Fatal("good read")
	}
	readDefault6 = func(uint32) (bool, string, error) { return false, "", errors.New("interrupted") }
	has, why := default6(table)
	if !has || !strings.Contains(why, "can't read table") || !strings.Contains(why, "fe80::1") {
		t.Fatalf("a failed read must keep the answer and say so: %v %q", has, why)
	}
	// Control: a read that works and finds none is "none" (lifetime 0).
	readDefault6 = func(uint32) (bool, string, error) { return false, "none", nil }
	if has, why := default6(table); has || why != "none" {
		t.Fatalf("%v %q", has, why)
	}
	// A table never read: a failure is no default, as before.
	readDefault6 = func(uint32) (bool, string, error) { return false, "", errors.New("x") }
	if has, _ := default6(7772); has {
		t.Fatal("no earlier answer")
	}
}
