package testbox

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// The stand-in's ping and traceroute in their programs' own words, for the browser tour of the tool windows
// (A-4919): a ping to an address in 203.0.113.0/24 or 2001:db8:203::/48 prints ping's lines, a reply a second
// tenth (Every times five) with every fifth one unanswered, and on a stop ping's summary; a traceroute walks four
// hops, the second with a lost probe, the third silent, the fourth the target, and with use-dns sends each hop's
// name a while after its line, as the real tool does (A-4913). A traceroute to 203.0.113.250 or 2001:db8:203::250
// is slow, a hop a second, for a test to stop part way.

var pingNet4, pingNet6 = netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:203::/48")

func pingLike(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && (pingNet4.Contains(a) || pingNet6.Contains(a))
}

func (t *Tool) ping(ctx context.Context, addr string, args map[string]any) (map[string]any, error) {
	count := intArg(args, "count", watchedDefault(ctx, 4))
	if count == 0 && !recon.Streaming(ctx) {
		return nil, errors.New("count 0 needs a caller watching")
	}
	sendSignal(t.Started, struct{}{})
	// With use-dns the real ping asks for the replying host's name: the stand-in's reverse lookup finds one for the
	// addresses ending in 1 (192.0.2.1, 2001:db8::1) and none for the rest, so both answers are seen.
	dns := args["use-dns"] == true || args["use-dns"] == "yes"
	host := ""
	if dns && (strings.HasSuffix(addr, ".1") || strings.HasSuffix(addr, "::1")) {
		host = "host1.example.net"
	}
	v6 := strings.Contains(addr, ":")
	head := fmt.Sprintf("PING %s (%s) 56(84) bytes of data.", addr, addr)
	if v6 {
		head = fmt.Sprintf("PING %s (%s) 56 data bytes", addr, addr)
	}
	emit := func(s string) {
		t.Made.Add(1)
		recon.Emit(ctx, map[string]any{"text": s})
	}
	emit(head)
	var rows []map[string]any
	sent, got := 0, 0
	var min, max, sum float64
	tick := time.NewTicker(5 * t.Every)
	defer tick.Stop()
	start := time.Now()
	stoppedBy := false
loop:
	for count == 0 || sent < count {
		select {
		case <-ctx.Done():
			stoppedBy = errors.Is(context.Cause(ctx), recon.ErrStopped)
			break loop
		case <-tick.C:
			sent++
			if sent%5 == 0 {
				emit(fmt.Sprintf("no answer yet for icmp_seq=%d", sent))
				rows = append(rows, map[string]any{"seq": sent, "status": "timeout"})
				continue
			}
			ms := 0.2 + float64(sent%7)*0.05
			got++
			sum += ms
			if got == 1 || ms < min {
				min = ms
			}
			if ms > max {
				max = ms
			}
			row := map[string]any{"seq": sent, "host": addr, "size": 64, "ttl": 64, "time": ms, "status": "ok"}
			from := addr
			if host != "" {
				from, row["name"] = host+" ("+addr+")", host
			}
			emit(fmt.Sprintf("64 bytes from %s: icmp_seq=%d ttl=64 time=%.3f ms", from, sent, ms))
			rows = append(rows, row)
		}
	}
	if ctx.Err() != nil && !stoppedBy {
		sendSignal(t.Ended, context.Cause(ctx))
		return nil, context.Cause(ctx)
	}
	loss := 100.0
	if sent > 0 {
		loss = float64(sent-got) * 100 / float64(sent)
	}
	lossText := strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.1f", loss), "0"), ".")
	emit("")
	emit(fmt.Sprintf("--- %s ping statistics ---", addr))
	emit(fmt.Sprintf("%d packets transmitted, %d received, %s%% packet loss, time %dms", sent, got, lossText, time.Since(start).Milliseconds()))
	flags := "-O -n "
	if dns {
		flags = "-O "
	}
	out := map[string]any{"command": "ping " + flags + addr, "lines": rows, "sent": sent, "received": got, "packet-loss": lossText, "stopped": stoppedBy}
	if got > 0 {
		avg := sum / float64(got)
		emit(fmt.Sprintf("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/0.010 ms", min, avg, max))
		out["min-rtt"], out["avg-rtt"], out["max-rtt"] = fmt.Sprintf("%.3f", min), fmt.Sprintf("%.3f", avg), fmt.Sprintf("%.3f", max)
	}
	sendSignal(t.Ended, context.Cause(ctx))
	return out, nil
}

// hopsTo are the stand-in's path to a target: who answers at each hop, nobody for a silent one.
func hopsTo(target netip.Addr) []netip.Addr {
	if target.Is6() {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8:1::1"), {}, target}
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), {}, target}
}

// nameOf is the stand-in's reverse lookup.
func nameOf(hop int) string {
	switch hop {
	case 1:
		return "gw1.example.net"
	case 2:
		return "core2.example.net"
	case 4:
		return "target.example.net"
	}
	return ""
}

func (t *Tool) trace(ctx context.Context, args map[string]any) (map[string]any, error) {
	addr, _ := args["address"].(string)
	target, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, errors.New("the stand-in traces to an address only")
	}
	queries := intArg(args, "queries", 3)
	dns := args["use-dns"] == true || args["use-dns"] == "yes"
	repeat := args["repeat"] == true || args["repeat"] == "yes"
	rounds := intArg(args, "count", watchedDefault(ctx, 10))
	if repeat && rounds == 0 && !recon.Streaming(ctx) {
		return nil, errors.New("count 0 needs a caller watching")
	}
	every := 3 * t.Every
	if strings.HasSuffix(addr, ".250") || strings.HasSuffix(addr, "::250") {
		every = time.Second
	}
	sendSignal(t.Started, struct{}{})
	hops := hopsTo(target)
	var mu sync.Mutex
	names := map[string]string{}
	var wg sync.WaitGroup
	ask := func(hop int, a netip.Addr) {
		if !dns || !a.IsValid() {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-time.After(8 * t.Every):
			case <-ctx.Done():
				return
			}
			if nm := nameOf(hop); nm != "" {
				mu.Lock()
				names[a.String()] = nm
				mu.Unlock()
				recon.Emit(ctx, map[string]any{"name": map[string]any{"hop": hop, "address": a.String(), "name": nm}, "text": "    " + a.String() + " is " + nm})
			}
		}()
	}
	wait := func(d time.Duration) bool {
		select {
		case <-time.After(d):
			return true
		case <-ctx.Done():
			return false
		}
	}
	var lines []map[string]any
	for i, a := range hops {
		if !wait(every) {
			break
		}
		h := i + 1
		var b strings.Builder
		fmt.Fprintf(&b, "%2d ", h)
		shown := false
		for q := 0; q < queries; q++ {
			lost := !a.IsValid() || (h == 2 && q == 1)
			if lost {
				b.WriteString(" *")
				lines = append(lines, map[string]any{"hop": h, "status": "timeout"})
				continue
			}
			ms := float64(h) + float64(q)*0.125
			if !shown {
				b.WriteString("  " + a.String())
				shown = true
			}
			fmt.Fprintf(&b, "  %.3f ms", ms)
			st := "ok"
			if a == target {
				st = "reached"
			}
			lines = append(lines, map[string]any{"hop": h, "status": st, "address": a.String(), "time": ms})
		}
		recon.Emit(ctx, map[string]any{"text": b.String()})
		ask(h, a)
	}
	if repeat {
		type st struct{ sent, n int }
		stats := make([]st, len(hops))
		for r := 0; (rounds == 0 || r < rounds) && ctx.Err() == nil; r++ {
			if !wait(every) {
				break
			}
			recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("round %d", r+1)})
			lines = nil
			for i, a := range hops {
				h := i + 1
				stats[i].sent++
				l := map[string]any{"hop": h, "sent": stats[i].sent, "status": "timeout"}
				addrText := "???"
				if a.IsValid() && !(h == 2 && r%4 == 1) {
					stats[i].n++
				}
				loss := float64(stats[i].sent-stats[i].n) * 100 / float64(stats[i].sent)
				l["loss"] = fmt.Sprintf("%.1f", loss)
				text := ""
				if stats[i].n > 0 {
					addrText = a.String()
					ms := float64(h)
					l["address"], l["time"], l["avg"], l["best"], l["worst"], l["std-dev"] = addrText, ms, ms, ms, ms, 0.0
					l["status"] = "ok"
					text = fmt.Sprintf("%2d  %-39s  loss %5s%%  sent %d  last %.3f  avg %.3f  best %.3f  worst %.3f  std-dev %.3f", h, addrText, l["loss"], stats[i].sent, ms, ms, ms, ms, 0.0)
				} else {
					text = fmt.Sprintf("%2d  %-39s  loss %5s%%  sent %d", h, addrText, l["loss"], stats[i].sent)
				}
				recon.Emit(ctx, map[string]any{"text": text})
				lines = append(lines, l)
			}
		}
	}
	stoppedBy := errors.Is(context.Cause(ctx), recon.ErrStopped)
	if ctx.Err() != nil && !stoppedBy {
		sendSignal(t.Ended, context.Cause(ctx))
		return nil, context.Cause(ctx)
	}
	wg.Wait()
	mu.Lock()
	for _, l := range lines {
		if a, _ := l["address"].(string); names[a] != "" {
			l["name"] = names[a]
		}
	}
	mu.Unlock()
	reached := false
	for _, l := range lines {
		if l["status"] == "reached" || (repeat && l["address"] == target.String()) {
			reached = true
		}
	}
	sendSignal(t.Ended, context.Cause(ctx))
	mode := "once"
	if repeat {
		mode = "repeat"
	}
	return map[string]any{"command": fmt.Sprintf("traceroute %s %s protocol=icmp max-hops=30 queries=%d %s", target, mode, queries, map[bool]string{true: "use-dns", false: "no-dns"}[dns]), "lines": lines, "reached": reached, "stopped": stoppedBy}, nil
}
