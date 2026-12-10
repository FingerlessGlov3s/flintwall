package dhcpd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The sizes the lease table is measured at: a site with tens of thousands of
// clients, and a few thousand static leases.
var leaseSizes = []int{10_000, 50_000, 100_000}

const (
	scaleServers = 200
	scaleStatics = 5000
)

func scaleMAC(i int) string {
	return fmt.Sprintf("02:00:%02x:%02x:%02x:%02x", i>>24&0xff, i>>16&0xff, i>>8&0xff, i&0xff)
}

func scaleAddr4(i int) string { return fmt.Sprintf("10.%d.%d.%d", 1+i/65024, (i/254)%256, 1+i%254) }
func scaleAddr6(i int) string {
	return fmt.Sprintf("2001:db8:%x:%x::%x", i/65536, (i/256)%256, 0x100+i%256)
}

// scaleKea4 and scaleKea6 are Kea's own lease records, as lease4-get-all and lease6-get-all give them.
func scaleKea4(n int) []Lease4 {
	out := make([]Lease4, n)
	for i := range out {
		out[i] = Lease4{Address: scaleAddr4(i), HWAddress: scaleMAC(i), ClientID: "01:" + scaleMAC(i), Hostname: fmt.Sprintf("host%d.example.net", i),
			SubnetID: uint32(1 + i%scaleServers), ValidLft: 3600, CLTT: 1_700_000_000 + int64(i%3600), State: 0,
			UserCtx: json.RawMessage(`{"ISC":{"client-classes":["KNOWN","flint-a"],"relay-agent-info":{"sub-options":"0x0104AABBCCDD02020A0B","remote-id":"0a0b"}}}`)}
	}
	return out
}

func scaleKea6(n int) []Lease6 {
	out := make([]Lease6, n)
	for i := range out {
		out[i] = Lease6{Address: scaleAddr6(i), Type: "IA_NA", DUID: "00:01:00:01:aa:bb:cc:dd:" + scaleMAC(i), IAID: uint32(i), HWAddress: scaleMAC(i),
			Hostname: fmt.Sprintf("host%d.example.net", i), SubnetID: uint32(1 + i%scaleServers), PreferLft: 1800, ValidLft: 3600,
			CLTT: 1_700_000_000 + int64(i%3600), State: 0}
	}
	return out
}

// bigKea answers one command per connection with a fixed reply written in 16 KB writes, and
// keeps the connection open after, as Kea does.
func bigKea(tb testing.TB, reply []byte) string {
	tb.Helper()
	sock := filepath.Join(tb.TempDir(), "k.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		tb.Skip("no unix sockets here: ", err)
	}
	tb.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var conns []net.Conn
	tb.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() {
				bufio.NewReader(c).ReadString('\n')
				for off := 0; off < len(reply); off += 16 << 10 {
					end := min(off+16<<10, len(reply))
					if _, err := c.Write(reply[off:end]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return sock
}

func keaReply(tb testing.TB, leases any) []byte {
	tb.Helper()
	b, err := json.MarshalIndent(map[string]any{"result": 0, "text": "ok", "arguments": map[string]any{"count": 0, "leases": leases}}, "", "    ")
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func BenchmarkControlLeases(b *testing.B) {
	for _, n := range leaseSizes {
		b.Run(fmt.Sprintf("v4/%dk", n/1000), func(b *testing.B) {
			sock := pagedSock(b, scaleKea4(n), nil)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ls, err := Control{Socket: sock}.Leases4(context.Background())
				if err != nil || len(ls) != n {
					b.Fatal(len(ls), err)
				}
			}
		})
		b.Run(fmt.Sprintf("v6/%dk", n/1000), func(b *testing.B) {
			sock := pagedSock(b, nil, scaleKea6(n))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ls, err := Control{Socket: sock}.Leases6(context.Background())
				if err != nil || len(ls) != n {
					b.Fatal(len(ls), err)
				}
			}
		})
	}
}

// valueEnd says a complete value could have arrived only when every bracket and string is closed,
// wherever the answer is cut into reads, including inside a string that holds brackets and quotes.
func TestValueEndSaysNotYetUntilTheValueIsWhole(t *testing.T) {
	docs := []string{
		`{"result":0,"arguments":{"leases":[{"hostname":"a}\"{b]\\","x":[1,2]},{"hostname":"[[["}]}}`,
		"{\n  \"result\": 0,\n  \"text\": \"}\\\\\",\n  \"arguments\": {}\n}\n",
		`[{"result":3,"text":"no leases"}]`,
	}
	for _, d := range docs {
		if !json.Valid([]byte(d)) {
			t.Fatalf("the test document is not JSON: %s", d)
		}
		trimmed := strings.TrimRight(d, "\n")
		for cut := 1; cut <= len(trimmed); cut++ {
			var v valueEnd
			if ok := v.feed([]byte(trimmed[:cut])); json.Valid([]byte(trimmed[:cut])) && !ok {
				t.Errorf("a valid prefix was not noticed at %d of %s", cut, d)
			}
		}
		// Whole, fed in pieces of every size, it says yes at the end and never before.
		for size := 1; size < 12; size++ {
			var v valueEnd
			var said []int
			for off := 0; off < len(trimmed); off += size {
				end := min(off+size, len(trimmed))
				if v.feed([]byte(trimmed[off:end])) {
					said = append(said, end)
				}
			}
			if len(said) != 1 || said[0] != len(trimmed) {
				t.Errorf("pieces of %d: said yes at %v, want only %d, for %s", size, said, len(trimmed), d)
			}
		}
	}
}

// A big answer from Kea is read whole, with the leases Kea sent, for both families, when its
// strings hold brackets and quotes. The answer is cut at awkward places by the server's writes.
func TestCallReadsABigAnswer(t *testing.T) {
	const n = 3000
	l4 := scaleKea4(n)
	for i := range l4 {
		if i%7 == 0 {
			l4[i].Hostname = `h"}{]\` + fmt.Sprint(i)
		}
	}
	got4, err := Control{Socket: pagedSock(t, l4, nil)}.Leases4(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got4) != n || got4[7].Hostname != `h"}{]\7` || got4[n-1].Address != scaleAddr4(n-1) || got4[0].SubnetID != 1 {
		t.Errorf("v4: %d leases, %q, %q", len(got4), got4[7].Hostname, got4[len(got4)-1].Address)
	}
	l6 := scaleKea6(n)
	got6, err := Control{Socket: pagedSock(t, nil, l6)}.Leases6(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got6) != n || got6[n-1].Address != scaleAddr6(n-1) || got6[5].DUID != l6[5].DUID {
		t.Errorf("v6: %d leases", len(got6))
	}
	// Control: an answer cut short, with the connection closed, is an error, not a short list.
	reply := keaReply(t, l4)
	sock := filepath.Join(t.TempDir(), "k.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		bufio.NewReader(c).ReadString('\n')
		c.Write(reply[:len(reply)-40])
		c.Close()
	}()
	if ls, err := (Control{Socket: sock}).Leases4(context.Background()); err == nil {
		t.Errorf("a cut answer read as %d leases", len(ls))
	}
}

func pagedSock(tb testing.TB, l4 []Lease4, l6 []Lease6) string {
	tb.Helper()
	s, _ := newPagedKea(tb, l4, l6)
	return s
}
