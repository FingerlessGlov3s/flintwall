//go:build linux

package logd

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// N-11: a config edit that drops a remote sink must not wait for that sink's connect to a collector
// that never answers (the connect timeout is 10 s). The collector is a port whose SYNs are dropped
// by a firewall rule, on loopback in IPv4 and in IPv6, and for TLS one that accepts and says
// nothing, so the handshake hangs. The control in each case is that the connect is really in
// flight when the edit is made (ss shows SYN-SENT, or the established connection to the silent
// listener), so a quick answer cannot come from a connect that was never started.

// blackhole drops TCP to port on loopback, both families, until the test ends.
func blackhole(t *testing.T, port int) {
	t.Helper()
	table := fmt.Sprintf("fwn11p%d", port)
	rules := fmt.Sprintf("add table inet %s\nadd chain inet %s in { type filter hook input priority -300; }\nadd rule inet %s in tcp dport %d drop\n", table, table, table, port)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("no nft to make a blackhole: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("nft", "delete", "table", "inet", table).Run() })
}

func ssOutput(state string, port int) string {
	out, _ := exec.Command("ss", "-tn", "state", state, "dport", "=", fmt.Sprintf(":%d", port)).CombinedOutput()
	return string(out)
}

// T-LOGD-7: dropping a remote sink doesn't wait out its in-flight connect or TLS handshake.
func TestN11DroppingASinkDoesNotWaitForItsConnect(t *testing.T) {
	needRoot(t)
	for _, tc := range []struct {
		name, network, addr, proto string
	}{
		{"tcp4", "tcp4", "127.0.0.1", "tcp"},
		{"tcp6", "tcp6", "::1", "tcp"},
		{"tls4-silent-handshake", "tcp4", "127.0.0.1", "tls"},
		{"tls6-silent-handshake", "tcp6", "::1", "tls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var port int
			state := "syn-sent"
			if tc.proto == "tls" {
				// Accepts and never speaks: the handshake waits for a ServerHello.
				l, err := net.Listen(tc.network, net.JoinHostPort(tc.addr, "0"))
				if err != nil {
					t.Skipf("no %s loopback: %v", tc.network, err)
				}
				defer l.Close()
				go func() {
					for {
						c, err := l.Accept()
						if err != nil {
							return
						}
						defer c.Close()
					}
				}()
				port = l.Addr().(*net.TCPAddr).Port
				state = "established"
			} else {
				l, err := net.Listen(tc.network, net.JoinHostPort(tc.addr, "0"))
				if err != nil {
					t.Skipf("no %s loopback: %v", tc.network, err)
				}
				port = l.Addr().(*net.TCPAddr).Port
				l.Close()
				blackhole(t, port)
			}
			c := &collector{addr: net.JoinHostPort(tc.addr, fmt.Sprint(port))}
			p := newProc(t)
			p.start()
			cfg := remoteConfig(c, Action{Protocol: tc.proto, Format: "rfc5424"})
			if tc.proto == "tls" {
				cfg.Actions[0].CheckCertificate = false
			}
			start := time.Now()
			p.setConfig(cfg)
			t.Logf("adding the sink took %v", time.Since(start))
			// The control: the connect is in flight.
			waitFor(t, "the connect to be in flight ("+state+")", 5*time.Second, func() bool {
				return strings.Contains(ssOutput(state, port), fmt.Sprint(port))
			})
			time.Sleep(500 * time.Millisecond)
			if !strings.Contains(ssOutput(state, port), fmt.Sprint(port)) {
				t.Fatalf("control: the connect is not in flight: %s", ssOutput(state, port))
			}
			// Drop the sink.
			cfg2 := Config{Kernel: true, NflogGroup: -1, Revision: 8, Actions: []Action{{Name: "disk", Target: "disk", DiskFileName: "log"}},
				Rules: []Rule{{ID: "r2", Severity: Debug, Action: "disk", Facility: -1}}}
			start = time.Now()
			if _, err := p.client().SetConfig(context.Background(), cfg2); err != nil {
				t.Fatal(err)
			}
			took := time.Since(start)
			t.Logf("TIMING %s: dropping the sink took %v", tc.name, took)
			if took > 2*time.Second {
				t.Errorf("the edit waited %v for the sink's connect", took)
			}
			if strings.Contains(ssOutput(state, port), fmt.Sprint(port)) {
				t.Errorf("the connect to the dropped sink is still there")
			}
		})
	}
}
