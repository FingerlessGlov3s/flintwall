//go:build linux

package netdev

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
)

// The neighbour read is measured against a real kernel table, so it needs a network namespace of
// its own: the benchmark makes interfaces and tens of thousands of neighbours. It runs only when
// FW_NETNS_BENCH=1, from inside a namespace made for it (unshare -n), as root:
//
//	go test -c -o netdev.test ./internal/recon/netdev
//	unshare -n env FW_NETNS_BENCH=1 ./netdev.test -test.run NeighScale -test.bench NeighScale
//
// Addresses are 10.0.0.0/8 and 2001:db8::/32, MACs are locally administered and made up, and the
// entries are permanent, so the table does not change while it is read.
var neighWorld sync.Once

func neighScaleWorld(tb testing.TB, ifaces, v4, v6 int) {
	neighWorld.Do(func() { buildNeighWorld(tb, ifaces, v4, v6) })
}

func buildNeighWorld(tb testing.TB, ifaces, v4, v6 int) {
	tb.Helper()
	if os.Getenv("FW_NETNS_BENCH") != "1" {
		tb.Skip("FW_NETNS_BENCH=1 and a network namespace of its own are needed")
	}
	var b strings.Builder
	for i := 0; i < ifaces; i++ {
		fmt.Fprintf(&b, "link add nd%03d type dummy\nlink set nd%03d up\n", i, i)
	}
	run := func(batch string) {
		cmd := exec.Command("ip", "-force", "-batch", "-")
		cmd.Stdin = strings.NewReader(batch)
		if out, err := cmd.CombinedOutput(); err != nil {
			tb.Fatalf("ip batch: %v: %.300s", err, out)
		}
	}
	run(b.String())
	b.Reset()
	for i := 0; i < v4; i++ {
		fmt.Fprintf(&b, "neigh add 10.%d.%d.%d lladdr 02:00:00:%02x:%02x:%02x dev nd%03d nud permanent\n", i>>16&255, i>>8&255, i&255, i>>16&255, i>>8&255, i&255, i%ifaces)
	}
	for i := 0; i < v6; i++ {
		fmt.Fprintf(&b, "neigh add 2001:db8:%x::%x lladdr 02:00:01:%02x:%02x:%02x dev nd%03d nud permanent\n", i>>16&0xffff, i&0xffff, i>>16&255, i>>8&255, i&255, i%ifaces)
	}
	run(b.String())
}

// neighDigest hashes what a read says of each entry that does not move with time.
func neighDigest(m map[string]NeighInfo) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		e := m[k]
		fmt.Fprintf(h, "%s|%s|%s|%s|%d|%t|%t|%t|%t|%t\n", k, e.Addr, e.Iface, e.MAC, e.State, e.Router, e.Proxy, e.Managed, e.ExtLearned, e.Used < 0)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func BenchmarkNeighScale(b *testing.B) {
	neighScaleWorld(b, 300, 80_000, 20_000)
	links, err := readLinks()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, err := readNeighs(links)
		if err != nil {
			b.Fatal(err)
		}
		if i == 0 {
			b.Logf("%d entries, digest %s", len(got), neighDigest(got))
		}
	}
}
