package ppp

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
)

// L2TPSpec is what an L2TP client asks of its tunnel, beside what pppd is given.
type L2TPSpec struct {
	ConnectTo     string
	Port          int
	Family        string // any, ipv4, ipv6
	SrcAddress    string
	UnderlayGW    string
	UnderlayIface string
	UnderlayTable string
	UnderlayDist  int
	// Strict is an underlay with underlay-fallback=no: an attempt waits for the rule that keeps this
	// box's own packets to the server in the client's table as well as the route (A-751).
	Strict     bool
	HostName   string
	Hello      int // seconds, 0 off
	MaxRetries int
	// RandomPort is false to send from port 1701.
	RandomPort  bool
	RetryAfter  time.Duration
	WindowSize  int
	FramingCaps []string
	// SendSeq and RecvSeq would set data sequencing on the PPPoL2TP socket. Not a setting, as the
	// server decides it (interfaces-vpn-ppp.md), so always off.
	SendSeq, RecvSeq bool
	ReorderAfter     time.Duration
}

// L2TPOf reads an L2TP client's tunnel settings. Pure.
func L2TPOf(r schema.EffRow) L2TPSpec {
	l := L2TPSpec{ConnectTo: r.Get("connect-to").Str(), Port: int(r.Get("l2tp-udp-port").Int()), Family: r.Get("connect-family").Str(),
		SrcAddress: r.Get("src-address").Str(), UnderlayGW: r.Get("underlay-gateway").Str(), UnderlayIface: r.Get("underlay-interface").Str(),
		UnderlayTable: r.Get("underlay-table").Str(), UnderlayDist: int(r.Get("underlay-distance").Int()), Strict: pschema.StrictUnderlay(r.Get), HostName: r.Get("host-name").Str(),
		MaxRetries: int(r.Get("max-retries").Int()), RandomPort: r.Get("random-source-port").Bool(), RetryAfter: dur(r.Get("retry-timeout")),
		WindowSize: int(r.Get("window-size").Int()), ReorderAfter: dur(r.Get("reorder-timeout"))}
	if h := r.Get("hello-interval"); !h.IsWord("none") && !h.IsZero() {
		l.Hello = int(h.Int())
	}
	for _, c := range r.Get("framing-caps").Items() {
		l.FramingCaps = append(l.FramingCaps, c.Str())
	}
	return l
}
