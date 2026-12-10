//go:build linux

package nettest

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// The event socket over the real web port, on both families (A-3478): a web session holding safe
// mode keeps the guard alive by the open socket, the socket's pings are answered, and a path that dies
// with no reset (a drop rule, so no packet and no RST) ends the attachment in about 30 seconds, and the
// guard's grace (10 s here) then reverts. The control is the same session with the path alive and the
// pings answered: the guard is still held well past the time the dead path lost it.

// dialEvents opens the event socket from a host, with a web session's cookie, inside the host's namespace.
func dialEvents(t *testing.T, h *fwHost, base, cookie, csrf string) *websocket.Conn {
	t.Helper()
	cfg, err := websocket.NewConfig("wss"+strings.TrimPrefix(base, "https")+"/rest/events", base)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TlsConfig = &tls.Config{InsecureSkipVerify: true}
	cfg.Header.Set("Cookie", cookie)
	cfg.Header.Set("X-Flintwall-CSRF", csrf)
	cfg.Header.Set("Sec-Fetch-Site", "same-origin")
	var ws *websocket.Conn
	inNS(t, h.ns, func() { ws, err = websocket.DialConfig(cfg) })
	if err != nil {
		t.Fatalf("the event socket at %s: %v", base, err)
	}
	return ws
}

// reader reads every message of a socket into a channel, answering pings while answer is set.
type evReader struct {
	ws     *websocket.Conn
	msgs   chan map[string]any
	answer chan bool
}

func newEvReader(ws *websocket.Conn) *evReader {
	r := &evReader{ws: ws, msgs: make(chan map[string]any, 256), answer: make(chan bool, 1)}
	r.answer <- true
	go func() {
		for {
			var s string
			if err := websocket.Message.Receive(ws, &s); err != nil {
				close(r.msgs)
				return
			}
			var m map[string]any
			if json.Unmarshal([]byte(s), &m) != nil {
				continue
			}
			if m["type"] == "ping" {
				ok := true
				select {
				case ok = <-r.answer:
					r.answer <- ok
				default:
				}
				if ok {
					websocket.Message.Send(ws, fmt.Sprintf(`{"type":"pong","t":%v}`, m["t"]))
				}
			}
			select {
			case r.msgs <- m:
			default:
			}
		}
	}()
	return r
}

func (r *evReader) next(t *testing.T, typ string, d time.Duration) map[string]any {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m, ok := <-r.msgs:
			if !ok {
				t.Fatalf("the socket closed while waiting for %s", typ)
			}
			if m["type"] == typ {
				return m
			}
		case <-deadline:
			t.Fatalf("no %s message in %s", typ, d)
		}
	}
}

func (r *evReader) silence() {
	select {
	case <-r.answer:
	default:
	}
	r.answer <- false
}

func TestEventSocketHeartbeatOverTheWebPort(t *testing.T) {
	r := newWebRig(t, nil)
	b := r.b
	held := func() bool {
		sm, _ := b.Get("/rest/safe-mode")["safe-mode"].(map[string]any)
		return sm != nil
	}
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		base := webURL(r.mgmt.gw(f), 443, "")
		ck, csrf := webCSRF(t, r.mgmt, base)
		call := func(path string, body string) (string, string) {
			return get(r.mgmt, base+path, "-X", "POST", "-H", "Cookie: "+ck, "-H", "X-Flintwall-CSRF: "+csrf,
				"-H", "Sec-Fetch-Site: same-origin", "-H", "Content-Type: application/json", "-d", body)
		}
		ws := dialEvents(t, r.mgmt, base, ck, csrf)
		rd := newEvReader(ws)
		hello := rd.next(t, "hello", 5*time.Second)
		if hello["instance"] == "" || hello["instance"] == nil {
			t.Fatalf("%s: hello: %v", name, hello)
		}
		if c, body := call("/rest/safe-mode", `{"action":"on"}`); c != "200" {
			t.Fatalf("%s: safe mode on: %s %s", name, c, body)
		}
		if m := rd.next(t, "safe-mode", 5*time.Second); m["op"] != "on" {
			t.Errorf("%s: safe-mode message: %v", name, m)
		}
		// Control: the path is alive and the pings are answered, for longer than the dead path below takes
		// to lose the guard, and the guard is still held (grace is 10 s here).
		time.Sleep(40 * time.Second)
		if !held() {
			t.Fatalf("%s: control: safe mode was lost with the socket open and answering", name)
		}
		// The path dies with no reset: every packet of the client's namespace is dropped, both ways. The
		// socket stays open on both ends, as it does when a cable is pulled in the middle.
		rd.silence()
		b0 := time.Now()
		r.mgmt.ns.Run("nft", "add", "table", "inet", "evdrop")
		r.mgmt.ns.Run("nft", "add", "chain", "inet", "evdrop", "in", "{ type filter hook input priority -300; policy drop; }")
		r.mgmt.ns.Run("nft", "add", "chain", "inet", "evdrop", "out", "{ type filter hook output priority -300; policy drop; }")
		defer r.mgmt.ns.Try("nft", "delete", "table", "inet", "evdrop")
		time.Sleep(15 * time.Second)
		if !held() {
			t.Errorf("%s: the guard was lost %s after the path died, before two pings could go unanswered", name, time.Since(b0).Round(time.Second))
		}
		eventually(t, 55*time.Second, name+": the guard goes when the path is dead", func() bool { return !held() })
		lost := time.Since(b0)
		t.Logf("%s: the path died, and the guard was reverted after %s (two missed pings at 10 s, then the 10 s grace)", name, lost.Round(time.Second))
		if lost > 55*time.Second {
			t.Errorf("%s: %s is longer than 30 s of pings and the 10 s grace", name, lost)
		}
		ws.Close()
		r.mgmt.ns.Try("nft", "delete", "table", "inet", "evdrop")
	}
}
