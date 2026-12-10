//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The shaping tests read the kernel with tc -s -d -j, never with the product's own netlink code, and
// measure rates with iperf3. Rates on a VM are noisy, so each is the median of three runs, and a
// limit passes between 75% and 103% of the configured rate: TCP's goodput is about 96% of what CAKE
// counts (1448 bytes of payload in a 1500-byte packet), the upper margin is CAKE's own overshoot on
// a burst, and the lower one leaves room for a slow VM. The controls run at hundreds of Mbit/s on a
// veth, so they can't fall inside the window.

// tcJSON runs tc -s -d -j in a namespace and decodes it.
func tcJSON(t testing.TB, n *NS, args ...string) []map[string]any {
	t.Helper()
	out := n.Run("tc", append([]string{"-s", "-d", "-j"}, args...)...)
	var v []map[string]any
	if strings.TrimSpace(out) == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("tc %v: %v\n%s", args, err, out)
	}
	return v
}

// rootQdisc is a device's root qdisc as tc shows it, or nil.
func rootQdisc(t testing.TB, n *NS, dev string) map[string]any {
	t.Helper()
	for _, q := range tcJSON(t, n, "qdisc", "show", "dev", dev) {
		if q["root"] == true {
			return q
		}
	}
	return nil
}

// qdiscAt is the qdisc whose parent is p, such as f1:2.
func qdiscAt(t testing.TB, n *NS, dev, parent string) map[string]any {
	t.Helper()
	for _, q := range tcJSON(t, n, "qdisc", "show", "dev", dev) {
		if q["parent"] == parent {
			return q
		}
	}
	return nil
}

func opts(q map[string]any) map[string]any {
	if q == nil {
		return map[string]any{}
	}
	o, _ := q["options"].(map[string]any)
	if o == nil {
		return map[string]any{}
	}
	return o
}

// iperfServer runs iperf3 servers in a namespace, on the given ports.
func iperfServer(t testing.TB, n *NS, ports ...int) {
	t.Helper()
	for _, p := range ports {
		cmd := exec.Command("ip", "netns", "exec", n.Name, "iperf3", "-s", "-p", strconv.Itoa(p))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() })
	}
	time.Sleep(300 * time.Millisecond)
}

// iperf measures TCP from a namespace to an address once, in bits a second as received. reverse
// sends from the server.
func iperf(t testing.TB, n *NS, addr string, port int, secs int, reverse bool, extra ...string) float64 {
	t.Helper()
	args := []string{"-J", "-c", addr, "-p", strconv.Itoa(port), "-t", strconv.Itoa(secs), "-O", "1"}
	if reverse {
		args = append(args, "-R")
	}
	args = append(args, extra...)
	var out string
	var err error
	for try := 0; try < 3; try++ {
		if out, err = n.Try("iperf3", args...); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("iperf3 %v: %v\n%s", args, err, out)
	}
	var doc struct {
		End struct {
			SumReceived struct {
				BPS float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("iperf3 JSON: %v\n%s", err, out)
	}
	return doc.End.SumReceived.BPS
}

// medianRate is the median of three iperf runs.
func medianRate(t testing.TB, n *NS, addr string, port int, reverse bool, extra ...string) float64 {
	t.Helper()
	var r []float64
	for i := 0; i < 3; i++ {
		r = append(r, iperf(t, n, addr, port, 3, reverse, extra...))
	}
	sort.Float64s(r)
	return r[1]
}

// within says a measured rate is a configured limit's: between 75% and 103% of it.
func rateWithin(got, limit float64) bool { return got >= 0.75*limit && got <= 1.03*limit }

func mbit(v float64) string { return fmt.Sprintf("%.1f Mbit/s", v/1e6) }

// tcNum reads a number out of tc's JSON.
func tcNum(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSuffix(x, ":"), 0, 64)
		return n
	}
	return -1
}

// tcMonitor records tc's events in a namespace until stopped, for "nothing changed".
func tcMonitor(t testing.TB, n *NS) (stop func() []string) {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tc", "monitor")
	var out strings.Builder
	cmd.Stdout = &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	return func() []string {
		time.Sleep(500 * time.Millisecond)
		syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		cmd.Wait()
		var lines []string
		for _, l := range strings.Split(out.String(), "\n") {
			if strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
		return lines
	}
}
