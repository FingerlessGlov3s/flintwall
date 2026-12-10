package web_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/metrics"
	"flintwall.org/flintwall/internal/recon"
	rtool "flintwall.org/flintwall/internal/recon/tool"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/tool"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/web"
)

// specialStandIn is the browser tour's stand-in for what M8 step 4b's windows read (A-4339): the /interface view
// and an Ethernet port's status with rates and rate-history, /tool/capture's run (tcpdump's own lines of both
// families, streamed through the real action route) and download (through the real download route), and the
// terminal socket (a CLI stand-in on the core's side of the real web process). It is not tcpdump, the kernel or
// the CLI: it says what they say, in their formats, and records what the page asked of it.
type specialStandIn struct {
	mu      sync.Mutex
	start   time.Time
	capArgs []map[string]any
	// term is what the terminal stand-in saw: the sizes it was told, pongs, and the lines typed.
	termSizes []string
	termPongs int
	termLines []string
	termOpen  int
}

func newSpecialStandIn() *specialStandIn { return &specialStandIn{start: time.Now()} }

func (s *specialStandIn) Name() string                                      { return "special-tour" }
func (s *specialStandIn) DependsOn() []string                               { return nil }
func (s *specialStandIn) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (s *specialStandIn) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (s *specialStandIn) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (s *specialStandIn) Check(context.Context, []recon.Op) error           { return nil }
func (s *specialStandIn) Apply(context.Context, []recon.Op) error           { return nil }
func (s *specialStandIn) Verify(context.Context, recon.State) []recon.Drift { return nil }

func specialTourObjects() []*schema.Object {
	return []*schema.Object{&iface.Interface, &iface.Ethernet, &iface.WireGuardPeer, &tool.Capture, &tool.Traffic}
}

// rate is a link's rate now: a slow wave, so a graph has a shape and a peak.
func (s *specialStandIn) rate(base float64, at time.Time) uint64 {
	return uint64(base * (1.5 + math.Sin(float64(at.Unix())/20)))
}

func (s *specialStandIn) ViewPaths() []string { return []string{iface.Interface.Path} }

func (s *specialStandIn) View(_ context.Context, path string, _ map[string]string) ([]map[string]any, error) {
	now := time.Now()
	if shotInterfaces != nil {
		return shotInterfaces(s, now), nil
	}
	row := func(name, typ string, running bool, base float64, mtu int) map[string]any {
		yn := map[bool]string{true: "yes", false: "no"}[running]
		owner := "static"
		// No config row names it: the loopback, the PPP link, and the ports with no /interface/ethernet row (only ether3
		// has one), as on a fresh box, whose rows open their type's add form filled in (A-5053).
		if typ == "loopback" || typ == "ppp" || name == "ether1" || name == "ether2" {
			owner = "kernel"
		}
		r := map[string]any{"owner": owner, "name": name, "type": typ, "running": yn, "disabled": "no", "flags": map[bool]string{true: "R", false: ""}[running], "rx-rate": uint64(0), "tx-rate": uint64(0)}
		// The MTU is a whole number in every list, 1500 or 9000 and never 1.46 KiB (A-4880), and a physical port has the
		// name it was first seen with (A-4881).
		r["mtu"], r["rx-byte"] = mtu, uint64(mtu)*1024 // 1500 KiB is 1.46 MiB: a byte counter still scales
		if typ == "ethernet" {
			r["default-name"] = name
		}
		if running {
			r["rx-rate"], r["tx-rate"] = s.rate(base, now), s.rate(base/4, now)
		}
		return r
	}
	return []map[string]any{
		row("ether1", "ethernet", true, 2e6, 1500), row("ether2", "ethernet", true, 9e6, 9000), row("ether3", "ethernet", true, 40e6, 1500),
		row("ppp0", "ppp", true, 12e6, 1492), row("tun0", "gre", true, 1e5, 1024), row("wg0", "wireguard", false, 0, 1420), row("vlan60", "vlan", true, 3e5, 1500), row("lo", "loopback", true, 1e3, 65536),
	}, nil
}

func (s *specialStandIn) StatusPaths() []string {
	return []string{iface.Ethernet.Path, iface.WireGuard.Path, iface.VLAN.Path, iface.WireGuardPeer.Path}
}

// uxu7Peers are the tour's WireGuard peers (the U7 part): three on wg0, one of them with a handshake 42 seconds ago, one
// ten minutes ago and one never, and one on wg1 with an IPv6 endpoint, so the tunnel's own tab shows three of the four
// and the Interfaces window's table shows all. The keys are made up, the addresses are of the documentation's ranges.
var uxu7Peers = []struct {
	tunnel, name, key, endpoint string
	port                        int
	age                         int // seconds since the handshake; 0 is never, and then the age is how long it has been watched
	rx, tx                      uint64
}{
	{"wg0", "alpha", "ERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzA=", "192.0.2.7", 51820, 42, 5000000, 1200000},
	{"wg0", "beta", "IiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEE=", "198.51.100.9", 51821, 600, 2048, 1024},
	{"wg0", "gamma", "MzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVI=", "", 0, 0, 0, 0},
	{"wg1", "delta", "REVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmM=", "2001:db8::77", 51822, 5, 3145728, 262144},
}

// peerStatus is a peer's status as netdev gives it: the handshake as a time and as an age, and the counters.
func peerStatus(name string, now time.Time) map[string]any {
	for _, p := range uxu7Peers {
		if p.name != name {
			continue
		}
		st := map[string]any{"rx-rate": uint64(8000), "tx-rate": uint64(2000), "rx": p.rx, "tx": p.tx, "current-endpoint-port": p.port, "endpoint-roamed": "no", "dynamic": "no"}
		if p.age > 0 {
			st["last-handshake"], st["last-handshake-age"] = now.Add(-time.Duration(p.age)*time.Second).UTC().Format(time.RFC3339), p.age
		} else {
			st["last-handshake-age"] = 900
		}
		return st
	}
	return map[string]any{}
}

// Status is an Ethernet port's: its rates now and the last 5 minutes of them, as netdev's sampler gives.
func (s *specialStandIn) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	now := time.Now()
	if row.Path() == iface.WireGuardPeer.Path {
		return peerStatus(row.Get("name").Str(), now), nil
	}
	if row.Path() != iface.Ethernet.Path {
		return s.tunnelStatus(row.Path(), now), nil
	}
	hist := make([]map[string]uint64, 0, 300)
	var peakR, peakT uint64
	for i := 299; i >= 0; i-- {
		at := now.Add(-time.Duration(i) * time.Second)
		rx, tx := s.rate(40e6, at), s.rate(10e6, at)
		peakR, peakT = max(peakR, rx), max(peakT, tx)
		hist = append(hist, map[string]uint64{"rx": rx, "tx": tx})
	}
	// A real port's status has a field called status, the link's state, and its rate: a window that unwraps a reply by it shows nothing.
	st := map[string]any{"status": "link-ok", "rate": "1000Mb/s", "running": "yes", "rx-rate": hist[299]["rx"], "tx-rate": hist[299]["tx"], "rx-packet-rate": uint64(3300), "tx-packet-rate": uint64(900),
		"peak-rx-rate": peakR, "peak-tx-rate": peakT, "rate-history": hist, "rx-error-rate": uint64(0), "tx-error-rate": uint64(0), "rx-drop-rate": uint64(2), "tx-drop-rate": uint64(0), "utilisation": "4% rx, 1% tx"}
	for k, v := range ethernetFacts(now) {
		st[k] = v
	}
	return st, nil
}

// ethernetFacts are the port's own fields as a real igb port words them (U6): a link partner that says nothing, long
// lists of modes and offloads, four queues each way with the driver's own counter names, a firmware string with a stray
// space, a transmit drop and a link that has gone down three times.
func ethernetFacts(now time.Time) map[string]any {
	st := map[string]any{
		"default-name": "ether3", "orig-mac-address": "02:00:5e:00:53:03", "full-duplex": true, "auto-negotiation": true,
		"supported": []string{"10M-baseT-half", "10M-baseT-full", "100M-baseT-half", "100M-baseT-full", "1G-baseT-full", "1G-baseT-half"},
		"advertising": []string{"10M-baseT-half", "10M-baseT-full", "100M-baseT-half", "100M-baseT-full", "1G-baseT-full"},
		"link-partner-advertising": []string{},
		"rx-flow-control": "on", "tx-flow-control": "off",
		"driver": "igb", "driver-version": "6.18.66-0-lts", "firmware-version": "0. 6-1", "bus-id": "0000:03:00.0",
		"priv-flags": []string{"legacy-rx=off", "disable-fw-lldp=on"},
		"rx-fcs-error": uint64(0), "rx-length-error": uint64(0), "rx-overflow": uint64(0), "rx-missed": uint64(0),
		"eee-active": false, "fec-active": "", "ring-current": "rx 256, tx 256", "ring-max": "rx 4096, tx 4096",
		"channels-current": 2, "channels-max": 2, "rss-table-source": "driver", "mdix": "",
		"driver-unreported": []string{}, "driver-refuses": []string{},
		"rx-byte": uint64(2406000000), "tx-byte": uint64(512000000), "rx-packet": uint64(1760626), "tx-packet": uint64(902114),
		"rx-error": uint64(0), "tx-error": uint64(0), "rx-drop": uint64(0), "tx-drop": uint64(4), "link-downs": uint64(3),
		"last-link-up-time": now.Add(-26 * time.Hour).UTC().Format(time.RFC3339), "last-link-down-time": now.Add(-26*time.Hour - 40*time.Second).UTC().Format(time.RFC3339),
	}
	offloads := []string{}
	for _, n := range []string{"rx-checksum", "tx-checksum-ipv4", "tx-checksum-ipv6", "scatter-gather", "tx-scatter-gather", "tx-tcp-segmentation", "tx-tcp-ecn-segmentation", "tx-tcp6-segmentation", "tx-gso-partial", "tx-udp-segmentation", "generic-segmentation-offload", "generic-receive-offload", "rx-vlan-offload", "tx-vlan-offload", "receive-hashing", "highdma", "rx-vlan-filter", "tx-gre-segmentation", "tx-ipxip4-segmentation", "tx-udp_tnl-segmentation", "tx-lockless", "hw-tc-offload", "rx-gro-list", "tx-vlan-stag-hw-insert"} {
		offloads = append(offloads, n)
	}
	st["active-offloads"] = offloads
	var rx, tx []string
	for q := 0; q < 4; q++ {
		rx = append(rx, fmt.Sprintf("rx_queue_%d_packets=%d", q, 815865-q*190000), fmt.Sprintf("rx_queue_%d_bytes=%d", q, 1157834872-q*250000000), fmt.Sprintf("rx_queue_%d_drops=%d", q, map[bool]int{true: 3, false: 0}[q == 2]), fmt.Sprintf("rx_queue_%d_csum_err=0", q), fmt.Sprintf("rx_queue_%d_alloc_failed=0", q))
		tx = append(tx, fmt.Sprintf("tx_queue_%d_packets=%d", q, 400000-q*60000), fmt.Sprintf("tx_queue_%d_bytes=%d", q, 120000000-q*20000000), fmt.Sprintf("tx_queue_%d_restart=%d", q, map[bool]int{true: 1, false: 0}[q == 1]))
	}
	st["rx-queue-stats"], st["tx-queue-stats"] = rx, tx
	return st
}

// tunnelStatus is a WireGuard tunnel's or a VLAN's status as the product declares it (the I1 part): the rates and their
// last 5 minutes, no errors or drops, a mark of 0, and an empty owner and utilisation, which the window says in words.
func (s *specialStandIn) tunnelStatus(path string, now time.Time) map[string]any {
	hist := make([]map[string]uint64, 0, 300)
	var peakR, peakT uint64
	for i := 299; i >= 0; i-- {
		at := now.Add(-time.Duration(i) * time.Second)
		rx, tx := s.rate(2e6, at), s.rate(5e5, at)
		peakR, peakT = max(peakR, rx), max(peakT, tx)
		hist = append(hist, map[string]uint64{"rx": rx, "tx": tx})
	}
	st := map[string]any{"mtu": 1420, "running": "yes", "rx-rate": hist[299]["rx"], "tx-rate": hist[299]["tx"], "rx-packet-rate": uint64(300), "tx-packet-rate": uint64(90),
		"peak-rx-rate": peakR, "peak-tx-rate": peakT, "rate-history": hist, "rx-error-rate": uint64(0), "tx-error-rate": uint64(0), "rx-drop-rate": uint64(0), "tx-drop-rate": uint64(0),
		"utilisation": "", "rx-byte": uint64(123456), "tx-byte": uint64(654321), "rx-error": uint64(0), "tx-error": uint64(0), "rx-drop": uint64(0), "tx-drop": uint64(0)}
	if path == iface.WireGuard.Path {
		st["public-key"], st["listen-port"], st["fwmark"], st["peer-count"], st["rx-bytes"], st["tx-bytes"], st["managed-by"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 51820, 0, 2, uint64(123456), uint64(654321), ""
	}
	return st
}

// captureLines are tcpdump's own lines, as it prints them with -nn: a TCP handshake over IPv4 and its reset, a
// retransmitted segment, an ICMP error of each family, and an IPv6 SYN, sent twice.
var captureLines = []string{
	"12:01:03.114201 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [S], seq 1000, win 64240, options [mss 1460,sackOK,TS val 1 ecr 0,nop,wscale 7], length 0",
	"12:01:03.126009 IP 198.51.100.20.443 > 192.0.2.10.51515: Flags [S.], seq 9000, ack 1001, win 65160, length 0",
	"12:01:03.126100 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [.], ack 1, win 502, length 0",
	"12:01:03.130000 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [P.], seq 1:518, ack 1, win 502, length 517",
	"12:01:03.540000 IP 192.0.2.10.51515 > 198.51.100.20.443: Flags [P.], seq 1:518, ack 1, win 502, length 517",
	"12:01:04.402000 IP 198.51.100.20.443 > 192.0.2.10.51515: Flags [R.], seq 1, ack 518, win 0, length 0",
	"12:01:05.000000 IP 192.0.2.1 > 192.0.2.10: ICMP 198.51.100.20 udp port 33434 unreachable, length 36",
	"12:01:05.100000 IP6 2001:db8::1 > 2001:db8::10: ICMP6, packet too big, mtu 1280, length 1240",
	"12:01:06.000000 IP6 2001:db8::10.40001 > 2001:db8:1234:5678:9abc:def0:1234:5678.443: Flags [S], seq 77, win 64800, length 0",
	"12:01:07.000000 IP6 2001:db8::10.40001 > 2001:db8:1234:5678:9abc:def0:1234:5678.443: Flags [S], seq 77, win 64800, length 0",
	"12:01:07.500000 IP6 2001:db8:1234:5678:9abc:def0:1234:5678.443 > 2001:db8::10.40001: Flags [F.], seq 1, ack 1, win 509, length 0",
}

// pcapBytes is a pcap's global header and one packet's record, which the download serves.
func pcapBytes() []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, []uint32{0xa1b2c3d4})
	binary.Write(&b, binary.LittleEndian, []uint16{2, 4})
	binary.Write(&b, binary.LittleEndian, []uint32{0, 0, 262144, 1})
	binary.Write(&b, binary.LittleEndian, []uint32{1, 0, 4, 4})
	b.Write([]byte{0xde, 0xad, 0xbe, 0xef})
	return b.Bytes()
}

func (s *specialStandIn) ActionPaths() []string { return []string{tool.CapturePath, tool.TrafficPath} }

func (s *specialStandIn) Action(ctx context.Context, path, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	switch path + " " + name {
	case tool.CapturePath + " run":
		s.mu.Lock()
		s.capArgs = append(s.capArgs, args)
		s.mu.Unlock()
		filter, _ := args["filter"].(string)
		// The core compiles the filter with tcpdump -d before anything runs, and says tcpdump's words (E-CAPTURE-1).
		if strings.Contains(filter, "bogus") {
			return nil, recon.BadArg("filter", "E-CAPTURE-1", "E-CAPTURE-1: tcpdump refused the filter: %s", rtool.TcpdumpRefusal(realTcpdumpStderr))
		}
		for _, l := range captureLines {
			recon.Emit(ctx, map[string]any{"text": l})
		}
		recon.Emit(ctx, map[string]any{"text": "skipped 5 lines"})
		// Then a steady stream, until the page lets go or 600 lines.
		n := 0
		for ; n < 600 && ctx.Err() == nil; n++ {
			recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("12:02:%02d.%06d IP6 2001:db8::10.40002 > 2001:db8::20.80: Flags [P.], seq %d:%d, ack 1, win 502, length 100", n/10%60, n, 1+100*n, 101+100*n)})
			time.Sleep(40 * time.Millisecond)
		}
		why := "count"
		if ctx.Err() != nil {
			why = "caller-gone"
		}
		return map[string]any{"command": "tcpdump -i " + fmt.Sprint(args["interface"]) + " -nn -- " + filter, "packets": len(captureLines) + n + 5, "stopped-by": why, "lines-skipped": 5, "dropped-by-kernel": 0, "file-name": args["file-name"]}, nil
	case tool.TrafficPath + " run":
		return s.trafficRun(ctx)
	case tool.CapturePath + " download":
		b := pcapBytes()
		return map[string]any{"file": &recon.File{Name: fmt.Sprint(args["name"]) + ".pcap", Size: int64(len(b)), ContentType: "application/vnd.tcpdump.pcap",
			Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }}}, nil
	}
	return nil, recon.ErrNoAction
}

// seededHistory is a traffic history with two days of ether3 behind it, one point a minute, with an hour of
// nothing two hours ago: the graph's longer ranges have data, and a gap.
func seededHistory() *metrics.Store {
	h := metrics.Open("", nil)
	port := "ether3"
	if shotMode {
		port = "ether1"
	}
	now := time.Now()
	for t := now.Add(-47 * time.Hour); t.Before(now); t = t.Add(20 * time.Second) {
		if t.After(now.Add(-3*time.Hour)) && t.Before(now.Add(-2*time.Hour)) {
			continue
		}
		v := uint64(30e6 * (1.2 + math.Sin(float64(t.Unix())/3600)))
		h.Add(port, t, v, v/4)
	}
	return h
}

// specialTourRows are the rows the step's windows need: an Ethernet port, and a WAN zone with it and a PPP
// session's link, so the dashboard and the map have a WAN of each kind.
func specialTourRows(b *testbox.Box, root commit.Actor, c string) {
	b.Add(root, c, iface.Ethernet.Path, testbox.F{"default-name": "ether3"})
	// A tunnel and a VLAN with rows of their own, for the I1 part: a row of the all-interfaces list opens their windows.
	wg0 := b.Add(root, c, iface.WireGuard.Path, testbox.F{"name": "wg0"})
	wg1 := b.Add(root, c, iface.WireGuard.Path, testbox.F{"name": "wg1"})
	for i, p := range uxu7Peers {
		f := testbox.F{"interface": map[string]string{"wg0": wg0, "wg1": wg1}[p.tunnel], "public-key": p.key, "name": p.name, "allowed-address": []any{fmt.Sprintf("192.0.2.%d/32", 10+i), fmt.Sprintf("2001:db8:7::%x/128", 10+i)}}
		if p.endpoint != "" {
			f["endpoint-address"], f["endpoint-port"] = p.endpoint, p.port
		}
		b.Add(root, c, iface.WireGuardPeer.Path, f)
	}
	b.Add(root, c, iface.VLAN.Path, testbox.F{"name": "vlan60", "vlan-id": 60, "parent": "ether3"})
	b.Add(root, c, "/firewall/zone", testbox.F{"name": "UPLINK", "color": "blue", "role": "wan", "interfaces": []any{"ether3", "ppp0"}})
}

var termFrames = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) {
		f := v.(termFrame)
		return f.data, f.typ, nil
	},
	Unmarshal: func(data []byte, t byte, v any) error {
		*(v.(*termFrame)) = termFrame{t, data}
		return nil
	},
}

type termFrame struct {
	typ  byte
	data []byte
}

// terminal wraps the core's web handler: /rest/terminal is answered by a CLI stand-in in the terminal socket's
// own protocol (binary keys and output, JSON text frames for resize, ping, pong and exit), as the PTY a real one
// needs is Linux's; everything else goes to the core.
func (s *specialStandIn) terminal(next http.Handler) http.Handler {
	ws := websocket.Server{Handshake: func(*websocket.Config, *http.Request) error { return nil }, Handler: s.serveTerm}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/terminal" {
			ws.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *specialStandIn) serveTerm(ws *websocket.Conn) {
	q := ws.Request().URL.Query()
	var mu sync.Mutex
	send := func(typ byte, b []byte) error {
		mu.Lock()
		defer mu.Unlock()
		return termFrames.Send(ws, termFrame{typ, b})
	}
	out := func(text string) { send(websocket.BinaryFrame, []byte(text)) }
	s.mu.Lock()
	s.termOpen++
	s.termSizes = append(s.termSizes, q.Get("rows")+"x"+q.Get("cols"))
	s.mu.Unlock()
	prompt := "[tour] > "
	// What a CLI's output can hold: bold, a 24-bit colour, a 256-colour, a link the page must not follow and a title
	// it must not take.
	// It asks for bracketed paste, as the real CLI does, and and holds a pasted block until Enter.
	out("\x1b[?2004h\x1b[1mFlintwall CLI stand-in\x1b[0m term=" + q.Get("term") + "\r\n" +
		"\x1b[38;2;255;0;0mtruecolour\x1b[0m \x1b[38;5;34mgreen\x1b[0m \x1b]8;;https://example.com/\x1b\\a link\x1b]8;;\x1b\\ \x1b]0;not-a-title\x07\r\n" + prompt)
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if send(websocket.TextFrame, []byte(`{"type":"ping"}`)) != nil {
					return
				}
			}
		}
	}()
	var line []byte
	var held []string
	inPaste := false
	run := func(cmd string) bool {
		s.mu.Lock()
		s.termLines = append(s.termLines, cmd)
		sizes, pongs := s.termSizes, s.termPongs
		s.mu.Unlock()
		switch cmd {
		case "exit":
			out("\r\n")
			send(websocket.TextFrame, []byte(`{"type":"exit","code":0}`))
			return true
		case "size":
			out("\r\nsize " + sizes[len(sizes)-1] + "\r\n" + prompt)
		case "pongs":
			out(fmt.Sprintf("\r\npongs %d\r\n%s", pongs, prompt))
		case "nobp":
			out("\x1b[?2004l\r\nbracketed paste off\r\n" + prompt)
		default:
			out("\r\nyou typed: " + cmd + "\r\n" + prompt)
		}
		return false
	}
	for {
		var f termFrame
		if termFrames.Receive(ws, &f) != nil {
			return
		}
		if f.typ == websocket.TextFrame {
			var m struct {
				Type       string
				Rows, Cols int
			}
			json.Unmarshal(f.data, &m)
			s.mu.Lock()
			switch m.Type {
			case "resize":
				s.termSizes = append(s.termSizes, fmt.Sprintf("%dx%d", m.Rows, m.Cols))
			case "pong":
				s.termPongs++
			}
			s.mu.Unlock()
			continue
		}
		// Like the real CLI: a bracketed paste is held, its lines shown and not run, until Enter. After the "nobp"
		// command the stand-in turns bracketed paste off, as a shell without it, and each line runs as it comes
		// (A-4429).
		data := f.data
		for i := 0; i < len(data); i++ {
			c := data[i]
			if bytes.HasPrefix(data[i:], []byte("\x1b[200~")) {
				inPaste, i = true, i+5
				continue
			}
			if bytes.HasPrefix(data[i:], []byte("\x1b[201~")) {
				inPaste, i = false, i+5
				continue
			}
			switch {
			case c == '\r' && inPaste:
				held = append(held, string(line))
				out("\r\nheld: " + string(line) + "\r\n")
				line = line[:0]
			case c == '\r':
				cmds := append(held, string(line))
				held, line = nil, line[:0]
				if len(cmds) > 1 && cmds[len(cmds)-1] == "" {
					cmds = cmds[:len(cmds)-1]
				}
				for _, cmd := range cmds {
					if run(cmd) {
						return
					}
				}
			case c == 0x7f && len(line) > 0:
				line = line[:len(line)-1]
				out("\b \b")
			case c >= 0x20 && c < 0x7f:
				line = append(line, c)
				out(string(c))
			}
		}
	}
}

// The stand-in answers through the real web process and core, both families, without Node: the capture's lines
// stream from the real action route, a bad filter is refused at the filter, and the history route answers.
func TestTourSpecialStandIn(t *testing.T) {
	tb := startTourBox(t)
	for fam, base := range tb.urls {
		cookie, csrf := webLogin(t, base, "alice", tb.pw)
		code, body := webDo(t, base, cookie, csrf, "POST", "/rest/tool/capture/action/run?stream=1", map[string]any{"interface": "any", "filter": "bogus", "save": true})
		if code != 400 || !strings.Contains(body, "E-CAPTURE-1") {
			t.Errorf("%s: a bad filter: %d %s", fam, code, body)
		}
		// The words of tcpdump's own promiscuous-mode lines (the real stderr is in the stand-in) must not reach the page.
		if strings.Contains(strings.ToLower(body), "promiscuous") {
			t.Errorf("%s: the refusal carries tcpdump's promiscuous-mode line: %s", fam, body)
		}
		code, body = webDo(t, base, cookie, csrf, "GET", "/rest/metrics/traffic?path=/interface&name=ether3&range=24h", nil)
		var h struct {
			Columns struct{ Rx []*float64 }
		}
		json.Unmarshal([]byte(body), &h)
		known, gaps := 0, 0
		for _, v := range h.Columns.Rx {
			if v == nil {
				gaps++
			} else {
				known++
			}
		}
		if code != 200 || len(h.Columns.Rx) != 1440 || known < 1300 || gaps < 59 {
			t.Errorf("%s: the history: %d, %d known, %d gaps", fam, code, known, gaps)
		}
	}
}

// webDo is one request through the web process as the page makes it: the session's cookie, and its CSRF header
// on a write.
func webDo(t *testing.T, base, cookie, csrf, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, base+path, rd)
	req.Header.Set("Cookie", web.CookieName+"="+cookie)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Content-Type", "application/json")
	if method != "GET" {
		req.Header.Set("X-Flintwall-CSRF", csrf)
	}
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// checkSpecialAfterTour reads back, apart from the page, what the tour asked of M8 step 4b's stand-in: each family's
// capture ran with the options the tour set and a pcap name the core accepts, after a refused filter; the terminal
// was told its size and a resize, and answered pings.
func checkSpecialAfterTour(t *testing.T, sp *specialStandIn) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	name := regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)
	var good int
	for _, a := range sp.capArgs {
		f, _ := a["filter"].(string)
		if strings.Contains(f, "bogus") {
			continue
		}
		fn, _ := a["file-name"].(string)
		if a["save"] != true || !name.MatchString(fn) || !strings.HasSuffix(fn, "-web") {
			t.Errorf("a capture's pcap name or save: %v", a)
		}
		if f == "host 192.0.2.10" || f == "host 2001:db8::10" {
			if a["link-header"] != true || fmt.Sprint(a["verbosity"]) != "2" || a["interface"] != "any" || a["use-dns"] != nil {
				t.Errorf("a capture's options: %v", a)
			}
			good++
		}
	}
	if good != 2 {
		t.Errorf("%d captures with the tour's options, want one a family: %v", good, sp.capArgs)
	}
	// One terminal a family from the special step, one from the UX step's Esc check (ux.mjs, A-4481) and one from the
	// the terminal checks (uxd2.mjs).
	if sp.termOpen != 6 || sp.termPongs < 6 || len(sp.termSizes) < 6 {
		t.Errorf("the terminals: %d opened, %d pongs, sizes %v", sp.termOpen, sp.termPongs, sp.termSizes)
	}
}

// What tcpdump 4.99 really prints for a refused filter on the "any" device (read on a real box): two promiscuous-mode
// lines before the error. The stand-in passes it through the core's own cleaning, so the page sees what a real box
// sends, and the tour's check that the words are absent can fail.
const realTcpdumpStderr = "tcpdump: WARNING: any: That device doesn't support promiscuous mode\n(Promiscuous mode not supported on the \"any\" device)\ntcpdump: can't parse filter expression: syntax error\n"

// trafficRun is /tool/traffic's stream as the core sends it (one table a second, and its text): seven flows of both
// families, whose order in the table changes from one table to the next and whose rates change, so the page's
// stable row order and its sort can be checked against values it knows. It runs until the page lets go.
func (s *specialStandIn) trafficRun(ctx context.Context) (map[string]any, error) {
	type flow = map[string]any
	mk := func(fam, src, dst string, sp, dp int, proto string, tx, rx int64) flow {
		return flow{"family": fam, "src-address": src, "dst-address": dst, "src-port": sp, "dst-port": dp, "ip-protocol": proto, "tx": tx, "rx": rx, "tx-packets": tx / 12000, "rx-packets": rx / 12000}
	}
	n := 0
	for ; n < 200 && ctx.Err() == nil; n++ {
		// Rates move with the table's number; the flow that is busiest changes, and the core's order is by rate, so it
		// shuffles: the page must not.
		flows := []flow{
			mk("ipv4", "192.0.2.10", "198.51.100.7", 40000, 443, "tcp", int64(9_000_000-n*100_000), 120_000),
			mk("ipv6", "2001:db8::10", "2001:db8:1234:5678:9abc:def0:1234:5678", 40001, 443, "tcp", int64(1_000_000+n*400_000), 8_000_000),
			mk("ipv4", "192.0.2.11", "203.0.113.5", 40002, 53, "udp", 3_000, 5_000),
			mk("ipv6", "2001:db8::11", "2001:db8::53", 40003, 53, "udp", 7_000, 4_000),
			mk("ipv4", "192.0.2.12", "198.51.100.9", 0, 0, "icmp", 2_000, 2_000),
			mk("ipv6", "2001:db8::12", "2001:db8::9", 0, 0, "icmpv6", 1_500, 1_500),
			mk("ipv4", "192.0.2.13", "198.51.100.10", 40004, 22, "tcp", 200_000, 3_000_000),
		}
		sort.SliceStable(flows, func(i, j int) bool {
			return flows[i]["tx"].(int64)+flows[i]["rx"].(int64) > flows[j]["tx"].(int64)+flows[j]["rx"].(int64)
		})
		var tx, rx int64
		for _, f := range flows {
			tx += f["tx"].(int64)
			rx += f["rx"].(int64)
		}
		recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("table %d", n)})
		recon.Emit(ctx, map[string]any{"table": map[string]any{
			"time": fmt.Sprintf("2030-01-01T00:00:%02dZ", n%60), "seconds": 1, "flows": flows,
			"total": map[string]any{"tx": tx, "rx": rx, "tx-packets": tx / 12000, "rx-packets": rx / 12000}, "other": map[string]any{"tx": 0, "rx": 0, "tx-packets": 0, "rx-packets": 0},
			"flows-folded": 0, "flows-held": len(flows), "dropped-by-kernel": 0, "malformed": 0, "fragments": 0,
		}})
		time.Sleep(700 * time.Millisecond)
	}
	return map[string]any{"command": "traffic on any", "stopped-by": "caller-gone", "tables": n}, nil
}
