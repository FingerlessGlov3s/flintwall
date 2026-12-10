package bird

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/routing"
)

// TestMeasureAlertsWithManyPeers is the measurement of Alerts cost, run on a lab VM with FW_MEASURE_ALERTS=1: one Alerts pass
// with n established peers, a socket table that holds a connection for each (the real file read and parsed for each
// peer's send queue, as the box does), and every peer with a limit-warning. It logs the time of a pass.
func TestMeasureAlertsWithManyPeers(t *testing.T) {
	if os.Getenv("FW_MEASURE_ALERTS") == "" {
		t.Skip("a measurement: set FW_MEASURE_ALERTS=1")
	}
	for _, n := range []int{100, 600} {
		rows := []row{
			{routing.BGPInstancePath, m("name", "edge", "as", 64512)},
			{routing.FilterPath, m("chain", "in", "match-prefix", []any{"0.0.0.0/0"}, "action", "accept")},
		}
		var proto, tcp6 strings.Builder
		tcp6.WriteString("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
		for i := 0; i < n; i++ {
			addr := fmt.Sprintf("2001:db8:1::%x", i+2)
			rows = append(rows, row{routing.BGPPeerPath, m("name", fmt.Sprintf("p%d", i), "instance", rid(0), "remote-address", addr, "remote-as", 64500+i, "in-filter", "in", "limit-warning", 80)})
			name := "bgp_" + strings.ToLower(rid(i+2))
			fmt.Fprintf(&proto, "1002-%s BGP --- up 2026-11-07 11:30:01.250 Established\n1006-  BGP state:          Established\n1006-    Neighbor address: %s\n1006-    TX pending:       %d bytes\n", name, addr, 100)
			a := netip.MustParseAddr(addr).As16()
			var h strings.Builder
			for w := 0; w < 16; w += 4 { // the file writes each 32-bit word reversed
				fmt.Fprintf(&h, "%02X%02X%02X%02X", a[w+3], a[w+2], a[w+1], a[w])
			}
			fmt.Fprintf(&tcp6, "%4d: 00000000000000000000000001000000:D431 %s:00B3 01 00000800:00000000 00:00000000 00000000     0        0 1 1\n", i, h.String())
		}
		proto.WriteString("0000 ")
		file := filepath.Join(t.TempDir(), "tcp6")
		if err := os.WriteFile(file, []byte(tcp6.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		r := newRig(t)
		e := effective(t, rows...)
		r.commit(t, e)
		r.s.tcpFiles = []string{file}
		r.c.answers["show protocols all"] = proto.String()
		d := mustDesired(t, r.s, e)
		r.s.Tick(context.Background(), nil)
		const reps = 5
		start := time.Now()
		for i := 0; i < reps; i++ {
			r.s.Alerts(context.Background(), d)
		}
		t.Logf("%d established peers: %v for an Alerts pass", n, time.Since(start)/reps)
	}
}
