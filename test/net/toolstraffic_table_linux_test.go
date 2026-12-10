//go:build linux

package nettest

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// The live traffic table's input as the real helper makes it: a TCP stream of 8 Mbit/s of each family crosses the
// box, and the table the web window draws (its `table` value, the JSON the core sends every interval) has one flow
// for it, with the addresses, ports and rates the window reads. The tables are written to TRAFFIC_TABLE_OUT (default:
// traffic-table.json in the temporary directory) as a fixture for the browser side's unit test.
func TestToolTrafficTableForTheWindow(t *testing.T) {
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 isn't installed on this machine")
	}
	l := newFwdLab(t)
	fixtures := map[string]any{}
	for fi, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t, l.a.t, l.c.t = t, t, t, t
			port := 5360 + fi
			src := f.pick("192.0.2.9", "2001:db8:50::9")
			dst := f.pick("198.51.100.9", "2001:db8:51::9")
			args := obj{"interface": "t0", "duration": "3s", "family": f.pick("ipv4", "ipv6"), "ip-protocol": "tcp", "port": port}
			// Control: with nothing running there is no flow for the port, so a flow below came from the stream.
			idle := l.b.Action("/rest/tool/traffic/action/run", args)
			if tb, _ := idle["table"].(map[string]any); tb != nil {
				if fl, _ := tb["flows"].([]any); len(fl) != 0 {
					t.Fatalf("flows with no stream running: %v", fl)
				}
			}
			bg(t, l.c, "iperf3", "-s", "-1", "-B", dst, "-p", strconv.Itoa(port))
			time.Sleep(500 * time.Millisecond)
			go l.a.Try("iperf3", "-"+f.pick("4", "6"), "-c", dst, "-p", strconv.Itoa(port), "-b", "8M", "-t", "8")
			time.Sleep(1500 * time.Millisecond)
			got := l.b.Action("/rest/tool/traffic/action/run", args)
			tb, ok := got["table"].(map[string]any)
			if !ok {
				t.Fatalf("no table in the answer: %v", got)
			}
			raw, _ := json.Marshal(tb)
			var dec struct {
				Flows []struct {
					Family string `json:"family"`
					Src    string `json:"src-address"`
					Dst    string `json:"dst-address"`
					DPort  int    `json:"dst-port"`
					Proto  string `json:"ip-protocol"`
					TX     int64  `json:"tx"`
					RX     int64  `json:"rx"`
					TXP    int64  `json:"tx-packets"`
					RXP    int64  `json:"rx-packets"`
				} `json:"flows"`
				Total struct {
					TX int64 `json:"tx"`
					RX int64 `json:"rx"`
				} `json:"total"`
				Held int `json:"flows-held"`
			}
			if err := json.Unmarshal(raw, &dec); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, fl := range dec.Flows {
				if fl.Src == src && fl.Dst == dst && fl.DPort == port && fl.Proto == "tcp" && fl.Family == f.pick("ipv4", "ipv6") {
					found = true
					// Read on t0 inbound: the stream's data is the flow's rx or tx by its direction; one of them is
					// the 8 Mbit/s stream (3 to 14 Mbit/s with the headers and the interval's edges), the other the acks.
					big := fl.TX
					if fl.RX > big {
						big = fl.RX
					}
					if big < 3_000_000 || big > 14_000_000 {
						t.Errorf("the flow's rate is %d bit/s, want about 8 Mbit/s: %+v", big, fl)
					}
					if fl.TXP+fl.RXP == 0 {
						t.Errorf("no packets counted: %+v", fl)
					}
				}
			}
			if !found {
				t.Errorf("no flow %s to %s port %d in %s", src, dst, port, raw)
			}
			if dec.Total.TX+dec.Total.RX < 3_000_000 || dec.Held < 1 {
				t.Errorf("the table's total is %d bit/s with %d flows held: %s", dec.Total.TX+dec.Total.RX, dec.Held, raw)
			}
			fixtures[f.name] = tb
		})
	}
	out := os.Getenv("TRAFFIC_TABLE_OUT")
	if out == "" {
		out = filepath.Join(os.TempDir(), "traffic-table.json")
	}
	b, _ := json.MarshalIndent(fixtures, "", "  ")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
