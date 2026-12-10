package fw

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
)

// The inet table's listing with one static set, as the reads after it see it.
const goneListing = `table inet flintwall {
	set z_LAN {
		type ifname
		elements = { "lan0" }
	}

	chain nat_post {
		type nat hook postrouting priority srcnat; policy accept;
	}
}
`

// A table deleted between its own listing and the reads of its sets is the table missing, and is said
// so: Actual reports no table, and verify names it, rather than the set read that tripped over it
// (A-3135). The controls: a set read that fails with the table still there is still an error, and a
// kernel where nothing goes reads the table and its set.
func TestATableThatGoesMidReadIsMissing(t *testing.T) {
	run := func(tableGoes, setFails bool) (recon.State, error) {
		f, err := New(Options{Root: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		listed := false
		f.fakeNft = func(_ string, args []string) (string, error) {
			line := strings.Join(args, " ")
			fail := errors.New("nft " + line + ": Error: No such file or directory")
			switch {
			case strings.HasSuffix(line, "list table "+nft.Family+" "+nft.Table):
				if listed && tableGoes {
					return "", fail
				}
				listed = true
				return goneListing, nil
			case strings.Contains(line, "list set "+nft.Family+" "+nft.Table+" z_LAN"):
				if setFails {
					return "", fail
				}
				return "table inet flintwall {\n\tset z_LAN {\n\t\ttype ifname\n\t}\n}\n", nil
			}
			return "", fail // no bootstrap, arp or trace table
		}
		return f.Actual(context.Background())
	}
	d := &Desired{Out: &nft.Output{}}

	t.Run("gone mid-read", func(t *testing.T) {
		raw, err := run(true, true)
		if err != nil {
			t.Fatalf("Actual gave the set read's error, not a missing table: %v", err)
		}
		a := raw.(*Actual)
		if a.Exists || len(a.Chains) != 0 || len(a.Sets) != 0 {
			t.Fatalf("a table that went reads as there: %+v", a)
		}
		drift := verify(d, a)
		if len(drift) != 1 || drift[0].Object != "table "+nft.Table || drift[0].Got != "missing" || !drift[0].MustHold {
			t.Errorf("verify: %+v", drift)
		}
	})
	t.Run("control: a set read fails with the table there", func(t *testing.T) {
		if _, err := run(false, true); err == nil || !strings.Contains(err.Error(), "z_LAN") {
			t.Errorf("a set that can't be read with its table there: %v", err)
		}
	})
	t.Run("control: nothing goes", func(t *testing.T) {
		raw, err := run(false, false)
		if err != nil {
			t.Fatal(err)
		}
		a := raw.(*Actual)
		if !a.Exists || a.Sets["z_LAN"].Hash == "" || len(a.Chains) != 1 {
			t.Errorf("the table read as %+v", a)
		}
	})
}
