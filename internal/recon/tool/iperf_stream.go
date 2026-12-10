package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"flintwall.org/flintwall/internal/recon"
)

// iperfStream reads iperf3's --json-stream: one JSON event a line, as it happens (A-520). Each
// interval, and the totals at the end, go on to the caller watching as lines of text, as iperf3
// prints them in a shell, and the events are put back together into the document -J would have
// made, so the result is read one way whether anyone watched or not.
type iperfStream struct {
	ctx       context.Context
	b         []byte
	start     json.RawMessage
	end       json.RawMessage
	intervals []json.RawMessage
	errText   string
	skipping  bool // a line past maxStreamLine is being thrown away to its end
}

// maxStreamLine bounds one event of iperf3's stream. The events are a few kilobytes; the server's iperf3
// parses what any host that reaches its port sends, so a line with no end must not be kept whole.
const maxStreamLine = 1 << 20

func (w *iperfStream) Write(p []byte) (int, error) {
	rest := p
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		if w.skipping {
			if i < 0 {
				return len(p), nil
			}
			w.skipping = false
			rest = rest[i+1:]
			continue
		}
		if i < 0 {
			w.b = append(w.b, rest...)
			if len(w.b) > maxStreamLine {
				w.b, w.skipping = nil, true
			}
			return len(p), nil
		}
		w.b = append(w.b, rest[:i]...)
		if len(w.b) <= maxStreamLine {
			w.line(w.b)
		}
		w.b = w.b[:0]
		rest = rest[i+1:]
	}
	return len(p), nil
}

func (w *iperfStream) emit(text string) { recon.Emit(w.ctx, map[string]any{"text": text}) }

func (w *iperfStream) line(l []byte) {
	var ev struct {
		Event string          `json:"event"`
		Data  json.RawMessage `json:"data"`
	}
	if json.Unmarshal(l, &ev) != nil {
		return
	}
	switch ev.Event {
	case "start":
		w.start = append(json.RawMessage(nil), ev.Data...)
		var st struct {
			Connected []struct {
				Local      string `json:"local_host"`
				LocalPort  int    `json:"local_port"`
				Remote     string `json:"remote_host"`
				RemotePort int    `json:"remote_port"`
			} `json:"connected"`
		}
		if json.Unmarshal(ev.Data, &st) == nil {
			for _, c := range st.Connected {
				w.emit(fmt.Sprintf("connected %s port %d to %s port %d", c.Local, c.LocalPort, c.Remote, c.RemotePort))
			}
		}
	case "end":
		w.end = append(json.RawMessage(nil), ev.Data...)
		for _, t := range endText(ev.Data) {
			w.emit(t)
		}
	case "error":
		_ = json.Unmarshal(ev.Data, &w.errText)
		if w.errText != "" {
			w.emit("iperf3: " + w.errText)
		}
	case "interval":
		w.intervals = append(w.intervals, append(json.RawMessage(nil), ev.Data...))
		var iv struct {
			Sum      iperfSum  `json:"sum"`
			SumBidir *iperfSum `json:"sum_bidir_reverse"`
		}
		if json.Unmarshal(ev.Data, &iv) == nil {
			if iv.SumBidir != nil {
				w.emit(sumText(iv.Sum, "TX"))
				w.emit(sumText(*iv.SumBidir, "RX"))
			} else {
				w.emit(sumText(iv.Sum, ""))
			}
		}
	}
}

// sumText is one line of iperf3's: the seconds, what moved and the rate, and the retransmits or
// datagrams lost, with a word at the end such as sender or receiver.
func sumText(s iperfSum, word string) string {
	text := fmt.Sprintf("%6.2f-%-6.2f sec  %s  %s", s.Start, s.End, humanBytes(s.Bytes), humanBits(s.Bits))
	if s.Retransmits != nil {
		text += fmt.Sprintf("  %d retr", *s.Retransmits)
	}
	if s.Lost != nil {
		text += fmt.Sprintf("  %d/%d lost", *s.Lost, s.Packets)
	}
	if word != "" {
		text += "  " + word
	}
	return text
}

// endText is iperf3's totals, from the end event: sent and received for TCP, the one sum for UDP,
// and each way's for --bidir.
func endText(data []byte) []string {
	var j iperfJSON
	if json.Unmarshal([]byte(`{"end":`+string(data)+`}`), &j) != nil {
		return nil
	}
	out := []string{"- - - - - - - - - - - - - - - - - - - - - - - - -"}
	for _, x := range []struct {
		s    *iperfSum
		word string
	}{{j.End.SumSent, "sender"}, {j.End.SumReceived, "receiver"}, {j.End.SentBidir, "sender, reverse"}, {j.End.RecvBidir, "receiver, reverse"}} {
		if x.s != nil {
			out = append(out, sumText(*x.s, x.word))
		}
	}
	if j.End.SumSent == nil && j.End.Sum != nil {
		out = append(out, sumText(*j.End.Sum, ""))
	}
	return append(out, fmt.Sprintf("CPU: this box %.1f%%, the other end %.1f%%", j.End.CPU.Host, j.End.CPU.Remote))
}

// document is what -J would have printed.
func (w *iperfStream) document() []byte {
	doc := map[string]any{"intervals": w.intervals}
	if len(w.start) > 0 {
		doc["start"] = w.start
	}
	if len(w.end) > 0 {
		doc["end"] = w.end
	}
	if w.errText != "" {
		doc["error"] = w.errText
	}
	b, _ := json.Marshal(doc)
	return b
}

func humanBits(b float64) string {
	for _, u := range []string{"bits", "Kbits", "Mbits", "Gbits"} {
		if b < 1000 || u == "Gbits" {
			return sig3(b) + " " + u + "/sec"
		}
		b /= 1000
	}
	return ""
}

// humanBytes is a size as iperf3 shows it, in powers of 1024.
func humanBytes(b float64) string {
	for _, u := range []string{"Bytes", "KBytes", "MBytes", "GBytes"} {
		if b < 1024 || u == "GBytes" {
			return sig3(b) + " " + u
		}
		b /= 1024
	}
	return ""
}

// sig3 is a number to about three figures, as iperf3 shows them, never in exponent form.
func sig3(f float64) string {
	switch {
	case f >= 99.95:
		return fmt.Sprintf("%.0f", f)
	case f >= 9.995:
		return fmt.Sprintf("%.1f", f)
	default:
		return fmt.Sprintf("%.2f", f)
	}
}
