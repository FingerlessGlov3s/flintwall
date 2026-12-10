package bird

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// statusRig is a rig with n BGP peers, half of them IPv6, an OSPF-free config, and BIRD's
// protocol dump answering for each peer.
func statusRig(t *testing.T, n int) (*rig, *schema.Effective) {
	t.Helper()
	r := newRig(t)
	rows := []row{{routing.BGPInstancePath, m("name", "edge", "as", 64512)}, {routing.BGPInstancePath, m("name", "edge2", "as", 64513)},
		{routing.FilterPath, m("chain", "in", "match-prefix", []any{"0.0.0.0/0"}, "action", "accept")}}
	var dump strings.Builder
	dump.WriteString("2002-Name       Proto      Table      State  Since         Info\n")
	for i := 0; i < n; i++ {
		addr := fmt.Sprintf("192.0.2.%d", 1+i%250)
		if i%2 == 1 {
			addr = fmt.Sprintf("2001:db8::%x", 1+i)
		}
		rows = append(rows, row{routing.BGPPeerPath, m("name", fmt.Sprintf("p%d", i), "instance", rid(0), "remote-address", addr, "remote-as", 64500+i%7, "in-filter", "in")})
	}
	e := effective(t, rows...)
	r.commit(t, e)
	r.c.cmds = nil
	for _, p := range e.Rows(routing.BGPPeerPath) {
		fmt.Fprintf(&dump, "1002-%s BGP        ---        up     2026-11-07 11:30:01.250  Established   \n", conf.Name("bgp", p.ID))
		dump.WriteString("1006-  Description:    x\n")
		fmt.Fprintf(&dump, "1006-  Neighbor address: %s%%eth0\n", p.Get("remote-address").String())
		dump.WriteString("1006-  Router ID:      192.0.2.9\n")
		for k := 0; k < 40; k++ { // BIRD's detail is long; it is most of what a dump costs
			fmt.Fprintf(&dump, "1006-  Detail line %d:     padding padding padding padding\n", k)
		}
	}
	dump.WriteString("0000 ")
	r.c.answers["show protocols all"] = dump.String()
	r.c.answers["show route table master4 count"] = "0000 1000 routes of 1000 routes in table master4"
	r.c.answers["show route table master6 count"] = "0000 7 routes of 7 routes in table master6"
	return r, e
}

func count(cmds []string, prefix string) int {
	n := 0
	for _, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// A listing's status is each row's own status, read from one protocol dump and one read of the
// applied model; both families' peers, the instance's counts included.
func TestStatusRowsAnswersWhatRowStatusDoes(t *testing.T) {
	r, eff := statusRig(t, 6)
	ctx := context.Background()
	for _, path := range []string{routing.BGPPeerPath, routing.BGPInstancePath} {
		er := eff.Rows(path)
		if len(er) == 0 {
			t.Fatalf("%s: no rows", path)
		}
		r.c.cmds = nil
		got := r.s.StatusRows(ctx, path, er)
		if len(got) != len(er) {
			t.Fatalf("%s: %d answers for %d rows", path, len(got), len(er))
		}
		if n := count(r.c.cmds, "show protocols all"); n != 1 {
			t.Errorf("%s: %d protocol dumps for the listing, wanted 1", path, n)
		}
		if n := count(r.c.cmds, "show route table master4"); path == routing.BGPInstancePath && n != 1 {
			t.Errorf("%s: %d route counts, wanted 1", path, n)
		}
		for i, row := range er {
			want, err := r.s.Status(ctx, row)
			if err != nil || got[i].Err != nil {
				t.Fatalf("%s %d: %v, %v", path, i, err, got[i].Err)
			}
			if !reflect.DeepEqual(want, got[i].Status) {
				t.Errorf("%s row %d: listing %v, row %v", path, i, got[i].Status, want)
			}
		}
	}
	// The control: asked a row at a time, each row dumps the protocols again.
	r.c.cmds = nil
	for _, row := range eff.Rows(routing.BGPPeerPath) {
		r.s.Status(ctx, row)
	}
	if n := count(r.c.cmds, "show protocols all"); n != 6 {
		t.Errorf("row by row: %d dumps, wanted 6", n)
	}
	// The values read are real: a peer's remote address comes out of the dump.
	st, _ := r.s.Status(ctx, eff.Rows(routing.BGPPeerPath)[1])
	if a, _ := st["resolved-remote-address"].(string); !strings.Contains(a, "2001:db8") && !strings.Contains(a, "192.0.2") {
		t.Errorf("remote address %q isn't from the dump", a)
	}
}

// A listing whose dump can't be read still answers each row, as a row alone does.
func TestStatusRowsKeepsAFailedDumpToTheRowsThatNeedIt(t *testing.T) {
	r, eff := statusRig(t, 2)
	r.c.errs = map[string]error{"show protocols all": fmt.Errorf("socket closed")}
	rows := eff.Rows(routing.BGPPeerPath)
	got := r.s.StatusRows(context.Background(), routing.BGPPeerPath, rows)
	for i, g := range got {
		want, _ := r.s.Status(context.Background(), rows[i])
		if g.Err != nil || !reflect.DeepEqual(g.Status, want) || g.Status["resolved-remote-address"] != "unknown" && g.Status["resolved-remote-address"] != "" {
			t.Errorf("row %d: %v %v", i, g.Status, g.Err)
		}
	}
	var _ recon.ListStatusSource = r.s
}

// FW_MEASURE=1: the status of n peers, a row at a time and as a listing, against a dump the
// size BIRD's is.
func TestMeasureBGPStatusListing(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("a measurement; FW_MEASURE=1")
	}
	for _, n := range []int{100, 600} {
		r, eff := statusRig(t, n)
		rows := eff.Rows(routing.BGPPeerPath)
		ctx := context.Background()
		t0 := time.Now()
		for _, row := range rows {
			r.s.Status(ctx, row)
		}
		each := time.Since(t0)
		t0 = time.Now()
		r.s.StatusRows(ctx, routing.BGPPeerPath, rows)
		one := time.Since(t0)
		t.Logf("%d peers: a row at a time %v, one listing %v", n, each, one)
	}
}
