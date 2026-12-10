//go:build linux

package netdev

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A pass that adds or removes many rules or static neighbours writes the record once, not
// once for each. Both families. The control is the kernel (read with iproute2) holding every one, and
// the record holding them too, so the batched write is not a lost one.
func TestManyRulesAndNeighboursAreOneWriteEach(t *testing.T) {
	if inOwnNetns(t) {
		return
	}
	ip := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	ip("link", "set", "lo", "up")
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "set", "d0", "up")
	k, _, set := freshKernel(t, t.TempDir())
	var rules *Rules
	var neigh *Neighbours
	for _, s := range set.Subsystems {
		switch x := s.(type) {
		case *Rules:
			rules = x
		case *Neighbours:
			neigh = x
		}
	}
	if rules == nil || neigh == nil {
		t.Fatal("subsystems missing")
	}
	const n = 30
	var rops, nops []recon.Op
	for i := 0; i < n; i++ {
		for _, fam := range []int{4, 6} {
			r := RuleSpec{Owner: fmt.Sprintf("test%d", i), Family: fam, Pref: 20000 + i, Action: 1, Table: 5000 + uint32(i), Suppress: -1}
			rops = append(rops, recon.Op{Data: ruleAction{Do: "create", Spec: r}})
		}
		nops = append(nops,
			recon.Op{Data: neighAction{Do: "set", Spec: NeighSpec{Addr: fmt.Sprintf("192.0.2.%d", 10+i), Iface: "d0", MAC: fmt.Sprintf("02:00:00:00:00:%02x", i+1), State: "permanent"}}},
			recon.Op{Data: neighAction{Do: "set", Spec: NeighSpec{Addr: fmt.Sprintf("2001:db8::%x", 10+i), Iface: "d0", MAC: fmt.Sprintf("02:00:00:00:01:%02x", i+1), State: "permanent"}}})
	}
	ctx := context.Background()
	base := k.saves
	if err := rules.Apply(ctx, rops); err != nil {
		t.Fatal(err)
	}
	if got := k.saves - base; got != 1 {
		t.Errorf("%d rules added with %d writes of the record, want 1", len(rops), got)
	}
	base = k.saves
	if err := neigh.Apply(ctx, nops); err != nil {
		t.Fatal(err)
	}
	if got := k.saves - base; got != 1 {
		t.Errorf("%d neighbours set with %d writes of the record, want 1", len(nops), got)
	}
	// Control: the kernel has them all, and so does the record.
	for fam, want := range map[string]int{"-4": n, "-6": n} {
		if got := strings.Count(ip(fam, "rule", "show"), "lookup 50"); got != want {
			t.Errorf("%s rules in the kernel: %d, want %d", fam, got, want)
		}
	}
	if got := strings.Count(ip("neigh", "show", "dev", "d0"), "PERMANENT"); got != 2*n {
		t.Errorf("neighbours in the kernel: %d, want %d", got, 2*n)
	}
	k.read(func(st *record) {
		if len(st.Rules) != 2*n || len(st.Neigh) != 2*n {
			t.Errorf("on record: %d rules, %d neighbours", len(st.Rules), len(st.Neigh))
		}
	})
	// The same pass again writes nothing: the entries are on record (neighbours).
	base = k.saves
	if err := neigh.Apply(ctx, nops); err != nil {
		t.Fatal(err)
	}
	if k.saves != base {
		t.Errorf("setting neighbours already on record wrote %d times", k.saves-base)
	}
	// Removing them all is one write, and the record is empty after it.
	var rem []recon.Op
	for key := range k.st.Neigh {
		rem = append(rem, recon.Op{Data: neighAction{Do: "remove", Key: key}})
	}
	base = k.saves
	if err := neigh.Apply(ctx, rem); err != nil {
		t.Fatal(err)
	}
	if got := k.saves - base; got != 1 {
		t.Errorf("%d neighbours removed with %d writes, want 1", len(rem), got)
	}
	var back record
	if ok, err := k.dir.Load(stateFile, &back); err != nil || !ok || len(back.Neigh) != 0 {
		t.Errorf("on disk after the removals: found %t, %d neighbours, %v", ok, len(back.Neigh), err)
	}
	if got := strings.Count(ip("neigh", "show", "dev", "d0"), "PERMANENT"); got != 0 {
		t.Errorf("neighbours left in the kernel: %d", got)
	}
}
