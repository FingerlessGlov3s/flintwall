package ppp

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Attempt is what pppd's log says about one run of it: one attempt, and the session if it
// connected. It's built up line by line, so a restart of the core reads the file from the top
// and comes to the same place.
type Attempt struct {
	Status      string   `json:"status"`
	LCP         string   `json:"lcp"`
	IPCP        string   `json:"ipcp"`
	IPv6CP      string   `json:"ipv6cp"`
	Auth        string   `json:"auth,omitempty"`
	AuthOK      bool     `json:"auth-ok,omitempty"`
	Iface       string   `json:"iface,omitempty"`
	ACName      string   `json:"ac-name,omitempty"`
	ACMAC       string   `json:"ac-mac,omitempty"`
	OfferedSvc  string   `json:"offered-service,omitempty"`
	ServiceName string   `json:"service-name,omitempty"`
	PADS        bool     `json:"pads,omitempty"`
	MaxPayload  string   `json:"max-payload,omitempty"`
	SessionID   int      `json:"session-id,omitempty"`
	OurMRU      int      `json:"our-mru,omitempty"`
	PeerMRU     int      `json:"peer-mru,omitempty"`
	Options     []string `json:"options,omitempty"`
	Multilink   string   `json:"multilink,omitempty"`
	Encoding    string   `json:"encoding,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Remote      string   `json:"remote-message,omitempty"`
	PeerName    string   `json:"peer-name,omitempty"`

	// What's half seen: a request of ours, and the options in it, until acked or rejected.
	ourReq   map[string][]string // protocol to options
	peerReq  map[string][]string
	ourAck   map[string]bool
	peerAck  map[string]bool
	mrruSent string
}

// AttemptSnap is an attempt with what is half seen of it, as the record keeps it.
type AttemptSnap struct {
	Attempt
	OurReq   map[string][]string `json:"our-req,omitempty"`
	PeerReq  map[string][]string `json:"peer-req,omitempty"`
	OurAck   map[string]bool     `json:"our-ack,omitempty"`
	PeerAck  map[string]bool     `json:"peer-ack,omitempty"`
	MrruSent string              `json:"mrru-sent,omitempty"`
}

// Snapshot copies the attempt for the record.
func (a *Attempt) Snapshot() *AttemptSnap {
	n := &AttemptSnap{Attempt: *a, MrruSent: a.mrruSent}
	n.Options = append([]string(nil), a.Options...)
	n.OurReq, n.PeerReq = copyReq(a.ourReq), copyReq(a.peerReq)
	n.OurAck, n.PeerAck = copyAck(a.ourAck), copyAck(a.peerAck)
	return n
}

// Restore makes the attempt a snapshot was taken of.
func (n *AttemptSnap) Restore() *Attempt {
	a := n.Attempt
	a.Options = append([]string(nil), n.Options...)
	// Line makes the maps only when there are none, so none may be left nil.
	a.ourReq, a.peerReq = nonNil(copyReq(n.OurReq)), nonNil(copyReq(n.PeerReq))
	a.ourAck, a.peerAck = nonNilB(copyAck(n.OurAck)), nonNilB(copyAck(n.PeerAck))
	a.mrruSent = n.MrruSent
	return &a
}

func copyReq(m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	o := make(map[string][]string, len(m))
	for k, v := range m {
		o[k] = append([]string(nil), v...)
	}
	return o
}

func nonNil(m map[string][]string) map[string][]string {
	if m == nil {
		return map[string][]string{}
	}
	return m
}

func nonNilB(m map[string]bool) map[string]bool {
	if m == nil {
		return map[string]bool{}
	}
	return m
}

func copyAck(m map[string]bool) map[string]bool {
	if len(m) == 0 {
		return nil
	}
	o := make(map[string]bool, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

// NewAttempt starts an attempt.
func NewAttempt(kind string) *Attempt {
	a := &Attempt{Status: "dialing", LCP: "initial", IPCP: "initial", IPv6CP: "initial"}
	if kind == KindPPPoE {
		a.Status = "discovering"
	}
	return a
}

var (
	packetRe  = regexp.MustCompile(`^(sent|rcvd) \[(LCP|IPCP|IPV6CP|PAP|CHAP) (\S+)(?: id=0x[0-9a-f]+)?(.*)\]$`)
	optRe     = regexp.MustCompile(`<([^>]*)>`)
	sessionRe = regexp.MustCompile(`^PPP session is (\d+)`)
	echoRe    = regexp.MustCompile(`^No response to (\d+) echo-requests`)
	termRe    = regexp.MustCompile(`^LCP terminated by peer(?: \((.*)\))?`)
	tagRe     = regexp.MustCompile(`\[service-name(?: ([^\]]*))?\]`)
	acTagRe   = regexp.MustCompile(`\[AC-name ([^\]]*)\]`)
)

// Line takes one line of the log, and says what happened that the supervisor acts on:
// "interface" once the PPP interface exists, "auth-failed", and "lcp-opened".
func (a *Attempt) Line(line string) string {
	line = strings.TrimRight(line, "\r\n")
	t := strings.TrimSpace(line)
	if a.ourReq == nil {
		a.ourReq, a.peerReq = map[string][]string{}, map[string][]string{}
		a.ourAck, a.peerAck = map[string]bool{}, map[string]bool{}
	}
	switch {
	case strings.HasPrefix(t, "Access-Concentrator: "):
		a.ACName = strings.TrimPrefix(t, "Access-Concentrator: ")
	case strings.HasPrefix(t, "Service-Name: "):
		a.OfferedSvc = strings.TrimPrefix(t, "Service-Name: ")
	case strings.HasPrefix(t, "AC-Ethernet-Address: "):
		a.ACMAC = strings.ToLower(strings.TrimPrefix(t, "AC-Ethernet-Address: "))
	case strings.HasPrefix(t, "Max-Payload: "):
		a.MaxPayload = strings.TrimPrefix(t, "Max-Payload: ")
	case strings.HasPrefix(t, "Recv PPPOE Discovery") && strings.Contains(t, " PADS "):
		a.PADS = true
	case a.PADS && a.SessionID == 0 && strings.HasPrefix(t, "[") && strings.Contains(t, "[service-name"):
		// The PADS's tags: the service it accepted, often empty, which means any.
		if m := tagRe.FindStringSubmatch(t); m != nil {
			a.ServiceName = m[1]
		}
		if m := acTagRe.FindStringSubmatch(t); m != nil && a.ACName == "" {
			a.ACName = m[1]
		}
	case sessionRe.MatchString(t):
		a.SessionID, _ = strconv.Atoi(sessionRe.FindStringSubmatch(t)[1])
		a.Status = "dialing"
	case strings.HasPrefix(t, "Using interface "):
		// The word is the peer's text as far as pppd copies it, so it isn't kept: the client's own name
		// is the interface.
		return "interface"
	case strings.HasPrefix(t, "Connect: "):
		a.Status = "dialing"
	case strings.HasPrefix(t, "Unable to complete PPPoE Discovery phase 1"):
		a.fail("discovery: no PADO from any concentrator")
	case strings.HasPrefix(t, "Unable to complete PPPoE Discovery phase 2"):
		a.fail("discovery: no PADS after the PADR")
	case strings.HasPrefix(t, "Remote message: "):
		a.Remote = strings.TrimPrefix(t, "Remote message: ")
	case strings.HasSuffix(t, "authentication failed") || strings.Contains(t, "authentication failed"):
		why := "authentication failed"
		if a.Remote != "" {
			why += ": " + a.Remote
		}
		a.fail(why)
		return "auth-failed"
	case strings.HasSuffix(t, "authentication succeeded"):
		a.AuthOK = true
		if a.Status == "verifying password" {
			a.Status = "dialing"
		}
	case echoRe.MatchString(t):
		a.fail("LCP echo timeout: no response to " + echoRe.FindStringSubmatch(t)[1] + " echo-requests")
	case termRe.MatchString(t):
		m := termRe.FindStringSubmatch(t)
		why := "peer-terminated"
		if m[1] != "" {
			why += ": " + m[1]
		}
		a.fail(why)
	case strings.HasPrefix(t, "Connect time expired"):
		a.fail("max-session-time reached")
	case strings.HasPrefix(t, "Terminating connection due to lack of activity"):
		a.fail("idle-timeout: no traffic")
	case strings.HasPrefix(t, "rcvd [CHAP Challenge") && strings.Contains(t, `name = "`):
		n := t[strings.Index(t, `name = "`)+8:]
		if i := strings.Index(n, `"`); i >= 0 {
			a.PeerName = n[:i]
		}
	case t == "Modem hangup":
		a.fail("hangup")
	case strings.HasPrefix(t, "IPCP: timeout sending Config-Requests"):
		a.fail("IPCP: no answer to Config-Requests")
		a.IPCP = "stopped"
	case strings.HasPrefix(t, "IPV6CP: timeout sending Config-Requests"):
		a.IPv6CP = "stopped"
	case strings.HasSuffix(t, "compression enabled"):
		a.Encoding = strings.TrimSuffix(t, " compression enabled")
	case strings.HasPrefix(t, "Peer refused to authenticate"), strings.HasPrefix(t, "peer refused to authenticate"):
		a.fail("the peer refused to authenticate")
	case strings.HasPrefix(t, "LCP: timeout sending Config-Requests"):
		a.fail("LCP: no answer to Config-Requests")
	}
	if m := packetRe.FindStringSubmatch(t); m != nil {
		return a.packet(m[1], m[2], m[3], m[4])
	}
	return ""
}

func (a *Attempt) fail(why string) {
	if a.Reason == "" {
		a.Reason = why
	}
}

func opts(s string) []string {
	var out []string
	for _, m := range optRe.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

func (a *Attempt) packet(dir, proto, code, rest string) string {
	o := opts(rest)
	st := a.stateOf(proto)
	if st == nil {
		return ""
	}
	switch {
	case dir == "sent" && code == "ConfReq":
		a.ourReq[proto] = o
		a.ourAck[proto] = false
		if *st == "initial" || *st == "opened" || *st == "stopped" {
			*st = "req-sent"
		}
		if proto == "LCP" {
			for _, x := range o {
				if strings.HasPrefix(x, "mrru ") {
					a.mrruSent = strings.TrimPrefix(x, "mrru ")
				}
			}
		}
	case dir == "rcvd" && code == "ConfReq":
		a.peerReq[proto] = o
	case dir == "sent" && code == "ConfAck":
		a.peerAck[proto] = true
		a.peerReq[proto] = o
		if a.ourAck[proto] {
			*st = "opened"
		} else {
			*st = "ack-sent"
		}
	case dir == "rcvd" && code == "ConfAck":
		a.ourAck[proto] = true
		if a.peerAck[proto] {
			*st = "opened"
		} else {
			*st = "ack-rcvd"
		}
	case dir == "rcvd" && code == "ConfRej" && proto == "LCP":
		for _, x := range o {
			if strings.HasPrefix(x, "mrru") {
				a.Multilink = "refused by peer"
			}
		}
	case code == "TermReq" || code == "TermAck":
		*st = "terminating"
	}
	if proto == "LCP" && *st == "opened" {
		return a.lcpOpened()
	}
	return ""
}

func (a *Attempt) stateOf(proto string) *string {
	switch proto {
	case "LCP":
		return &a.LCP
	case "IPCP":
		return &a.IPCP
	case "IPV6CP":
		return &a.IPv6CP
	}
	return nil
}

// lcpOpened works out what LCP agreed, once both sides have acked.
func (a *Attempt) lcpOpened() string {
	first := len(a.Options) == 0
	a.Options = nil
	a.OurMRU, a.PeerMRU = 0, 0
	auth := "none"
	for _, x := range a.ourReq["LCP"] {
		a.Options = append(a.Options, "ours: "+x)
		if v, ok := strings.CutPrefix(x, "mru "); ok {
			a.OurMRU, _ = strconv.Atoi(v)
		}
		if v, ok := strings.CutPrefix(x, "mrru "); ok && a.Multilink != "refused by peer" {
			a.Multilink = "negotiated " + v
		}
	}
	for _, x := range a.peerReq["LCP"] {
		a.Options = append(a.Options, "peer: "+x)
		if v, ok := strings.CutPrefix(x, "mru "); ok {
			a.PeerMRU, _ = strconv.Atoi(v)
		}
		if v, ok := strings.CutPrefix(x, "auth "); ok {
			auth = AuthName(v)
		}
	}
	if a.mrruSent == "" && a.Multilink == "" {
		a.Multilink = "off"
	}
	a.Auth = auth
	if auth != "none" && !a.AuthOK && first {
		a.Status = "verifying password"
	}
	if first {
		return "lcp-opened"
	}
	return ""
}

// AuthName turns LCP's auth option into the setting's word.
func AuthName(v string) string {
	switch {
	case v == "pap":
		return "pap"
	case strings.HasPrefix(v, "chap MS-v2"):
		return "mschap2"
	case strings.HasPrefix(v, "chap MS"):
		return "mschap1"
	case strings.HasPrefix(v, "chap"):
		return "chap"
	case strings.HasPrefix(v, "eap"):
		return "eap"
	}
	return v
}

// ExitMeaning is what pppd(8) says an exit status means.
func ExitMeaning(code int) string {
	m := map[int]string{0: "the link was ended normally", 1: "a fatal error", 2: "an error in the options", 3: "not run as root",
		4: "the kernel has no PPP", 5: "ended by a signal", 6: "couldn't lock the device", 7: "couldn't open the device",
		8: "the connect script failed", 9: "the pty command failed", 10: "negotiation failed", 11: "the peer refused to authenticate",
		12: "idle", 13: "the connect time limit", 14: "callback", 15: "the peer stopped answering echoes", 16: "hangup",
		17: "a loopback was detected", 18: "the init script failed", 19: "authentication to the peer failed", 20: "the peer is busy"}
	if s, ok := m[code]; ok {
		return fmt.Sprintf("%d, %s", code, s)
	}
	return strconv.Itoa(code)
}
