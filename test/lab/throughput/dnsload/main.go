// Command dnsload sends DNS queries over UDP as fast as the server answers them, or at a set
// rate, and says how many were answered, how fast, and how long they took: the resolver step of
// the throughput baseline (docs/design/throughput-baseline.md, step 13).
//
//	dnsload -server 192.0.2.1:53 -names hit -count 1000 -workers 8 -inflight 32 -secs 10
//
// Each worker has its own socket and keeps -inflight queries outstanding, each with its own id;
// an answer is matched by id, and a query unanswered after a second is counted lost and sent
// again. Names are <prefix><n>.<zone> for n below -count, in turn, so a small -count is all cache
// hits after the first round, and -unique makes every query a new name: a miss each time. With
// -fresh, each query has a socket, and a source port, of its own, as a resolver's or a stub's
// queries do, so each is a new connection to a firewall on the path; a worker then has one query out
// at a time, and -inflight is ignored. -rate paces the queries a second over all workers (0: as fast
// as they're answered).
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	server := flag.String("server", "", "the resolver, address:port")
	zone := flag.String("zone", "lab.example", "the zone names are made under")
	prefix := flag.String("prefix", "h", "each name's first label starts with this")
	count := flag.Int("count", 1000, "how many names, in turn")
	unique := flag.Bool("unique", false, "a new name for every query, so each is a miss")
	qtype := flag.String("type", "A", "A or AAAA")
	workers := flag.Int("workers", 8, "sockets, each with its own goroutine")
	inflight := flag.Int("inflight", 32, "queries outstanding on each socket")
	secs := flag.Int("secs", 10, "how long")
	fresh := flag.Bool("fresh", false, "a new socket, and source port, for every query")
	rate := flag.Int("rate", 0, "queries a second over all workers, with -fresh (0: as fast as answered)")
	flag.Parse()
	if *server == "" {
		fmt.Fprintln(os.Stderr, "dnsload: -server is required")
		os.Exit(2)
	}
	qt := uint16(1)
	if *qtype == "AAAA" {
		qt = 28
	}
	var sent, answered, lost, nx, other atomic.Int64
	var lmu sync.Mutex
	var lat []time.Duration
	var seq atomic.Int64
	deadline := time.Now().Add(time.Duration(*secs) * time.Second)
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < *workers && *fresh; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1500)
			var mine []time.Duration
			for time.Now().Before(deadline) {
				n := seq.Add(1)
				if *rate > 0 {
					if wait := time.Until(start.Add(time.Duration(float64(n) / float64(*rate) * float64(time.Second)))); wait > 0 {
						time.Sleep(wait)
					}
				}
				name := fmt.Sprintf("%s%d.%s", *prefix, n%int64(*count), *zone)
				if *unique {
					name = fmt.Sprintf("%s%d-%d.%s", *prefix, n, rand.IntN(1<<30), *zone)
				}
				conn, err := net.Dial("udp", *server)
				if err != nil {
					lost.Add(1)
					continue
				}
				id := uint16(rand.IntN(65536))
				t0 := time.Now()
				conn.Write(query(id, name, qt))
				sent.Add(1)
				conn.SetReadDeadline(t0.Add(time.Second))
				got := false
				for {
					k, err := conn.Read(buf)
					if err != nil {
						break
					}
					if k >= 12 && binary.BigEndian.Uint16(buf) == id {
						got = true
						break
					}
				}
				conn.Close()
				if !got {
					lost.Add(1)
					continue
				}
				answered.Add(1)
				switch buf[3] & 0x0f {
				case 0:
				case 3:
					nx.Add(1)
				default:
					other.Add(1)
				}
				if len(mine) < 200000 {
					mine = append(mine, time.Since(t0))
				}
			}
			lmu.Lock()
			lat = append(lat, mine...)
			lmu.Unlock()
		}()
	}
	for w := 0; w < *workers && !*fresh; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("udp", *server)
			if err != nil {
				fmt.Fprintln(os.Stderr, "dnsload:", err)
				os.Exit(1)
			}
			defer conn.Close()
			out := map[uint16]time.Time{}
			var mu sync.Mutex
			send := func() {
				n := seq.Add(1)
				name := fmt.Sprintf("%s%d.%s", *prefix, n%int64(*count), *zone)
				if *unique {
					name = fmt.Sprintf("%s%d-%d.%s", *prefix, n, rand.IntN(1<<30), *zone)
				}
				mu.Lock()
				var id uint16
				for {
					id = uint16(rand.IntN(65536))
					if _, busy := out[id]; !busy {
						break
					}
				}
				out[id] = time.Now()
				mu.Unlock()
				conn.Write(query(id, name, qt))
				sent.Add(1)
			}
			for i := 0; i < *inflight; i++ {
				send()
			}
			buf := make([]byte, 1500)
			var mine []time.Duration
			for time.Now().Before(deadline) {
				conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, err := conn.Read(buf)
				now := time.Now()
				if err == nil && n >= 12 {
					id := binary.BigEndian.Uint16(buf)
					mu.Lock()
					t0, ok := out[id]
					delete(out, id)
					mu.Unlock()
					if ok {
						answered.Add(1)
						switch buf[3] & 0x0f {
						case 0:
						case 3:
							nx.Add(1)
						default:
							other.Add(1)
						}
						if len(mine) < 200000 {
							mine = append(mine, now.Sub(t0))
						}
						send()
					}
				}
				// Lost ones are sent again, so the window stays full.
				mu.Lock()
				var gone []uint16
				for id, t0 := range out {
					if now.Sub(t0) > time.Second {
						gone = append(gone, id)
					}
				}
				for _, id := range gone {
					delete(out, id)
				}
				mu.Unlock()
				for range gone {
					lost.Add(1)
					send()
				}
			}
			lmu.Lock()
			lat = append(lat, mine...)
			lmu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) string {
		if len(lat) == 0 {
			return "-"
		}
		return fmt.Sprint(lat[int(float64(len(lat)-1)*p)].Round(time.Microsecond))
	}
	fmt.Printf("sent=%d answered=%d lost=%d qps=%d nxdomain=%d other-rcode=%d p50=%s p99=%s p999=%s\n", sent.Load(), answered.Load(), lost.Load(),
		answered.Load()/int64(*secs), nx.Load(), other.Load(), pct(0.5), pct(0.99), pct(0.999))
}

// query is one DNS query, recursion desired, with an EDNS0 record for a 1232-byte answer.
func query(id uint16, name string, qt uint16) []byte {
	b := make([]byte, 12, 64+len(name))
	binary.BigEndian.PutUint16(b[0:], id)
	b[2] = 0x01 // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[10:], 1)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0, byte(qt>>8), byte(qt), 0, 1)
	// OPT: root name, type 41, class = UDP size, TTL 0, no data.
	return append(b, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
}
