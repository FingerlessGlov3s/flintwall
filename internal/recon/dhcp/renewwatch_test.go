package dhcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	dschema "flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/wan/hook"
)

func shortRenewWait(t *testing.T) {
	t.Helper()
	w, p := renewWait, renewPoll
	renewWait, renewPoll = 400*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { renewWait, renewPoll = w, p })
}

// watchingRecorder is a dhcpcd whose interface can be watched: the test puts the server's answers in.
type watchingRecorder struct {
	*ctlRecorder
	replies chan ServerReply
	watched []string
}

func (w *watchingRecorder) WatchReplies(_ context.Context, iface string) (<-chan ServerReply, error) {
	w.watched = append(w.watched, iface)
	return w.replies, nil
}

func bound4(server string) map[string]string {
	return map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": "192.0.2.100", "new_subnet_cidr": "24",
		"new_routers": "192.0.2.1", "new_dhcp_server_identifier": server, "new_dhcp_lease_time": "3600"}
}

// A-5481: a Renew says what came of it. On the real box the server
// NAKed seven renewals, dhcpcd (whose socket for a bound lease takes no broadcast) never saw one, and
// the action said "asked ... to renew", renew-failures stayed 0 and nothing was logged. Each outcome
// here has its own words, count and log line; the renewed case is the control for the refused one
// (nothing counted, no warning), and an ACK the watch sees is not taken for a refusal.
func TestRenewSaysWhatCameOfIt(t *testing.T) {
	shortRenewWait(t)
	key := Key("wan0", 4)
	for _, c := range []struct {
		name     string
		server   func(s *Subsystem, w *watchingRecorder)
		outcome  string
		says     []string
		failures int
		logged   string // the event logged at warning, "" for none
	}{
		{"renewed (control)", func(s *Subsystem, _ *watchingRecorder) {
			env := bound4("192.0.2.2")
			env["reason"] = "RENEW"
			s.Clients.Hook(hook.Message{Owner: key, Env: env})
		}, "renewed", []string{"renewed wan0's lease of 192.0.2.100 from 192.0.2.2", "next renewal is due in"}, 0, ""},
		{"an ACK the watch sees, then the renewal (control)", func(s *Subsystem, w *watchingRecorder) {
			w.replies <- ServerReply{Type: dhcpACK, Server: "192.0.2.2"}
			env := bound4("192.0.2.2")
			env["reason"] = "RENEW"
			s.Clients.Hook(hook.Message{Owner: key, Env: env})
		}, "renewed", []string{"renewed wan0's lease"}, 0, ""},
		{"a NAK dhcpcd did not see", func(_ *Subsystem, w *watchingRecorder) {
			w.replies <- ServerReply{Type: dhcpNAK, Server: "192.0.2.2", Message: "wrong address"}
		}, "refused", []string{"the server 192.0.2.2 refused the renewal of wan0's lease of 192.0.2.100 (wrong address)", "The address is kept while the lease lasts"}, 1, "renew-refused"},
		{"a NAK dhcpcd saw", func(s *Subsystem, _ *watchingRecorder) {
			s.Clients.Hook(hook.Message{Owner: key, Env: map[string]string{"reason": "NAK", "old_dhcp_server_identifier": "192.0.2.2"}})
		}, "dropped", []string{"the renewal of wan0's lease of 192.0.2.100 failed (NAK from 192.0.2.2)", "asking for a new one"}, 0, "lease-nak"},
		{"no answer", func(*Subsystem, *watchingRecorder) {}, "unanswered", []string{"no answer came in", "The client keeps trying"}, 1, "renew-unanswered"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			s, p := renewRig(t, slog.New(slog.NewTextHandler(&buf, nil)))
			w := &watchingRecorder{ctlRecorder: p, replies: make(chan ServerReply, 4)}
			s.proc = w
			s.Clients.Hook(hook.Message{Owner: key, Env: bound4("192.0.2.2")})
			p.onControl = func(string) { c.server(s, w) }
			buf.Reset()
			out, err := s.Action(context.Background(), dschema.DHCP4ClientPath, "renew", clientRow(t, dschema.DHCP4ClientPath), "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(w.watched, " ") != "wan0" {
				t.Errorf("watched %q, want wan0", w.watched)
			}
			if out["outcome"] != c.outcome {
				t.Errorf("outcome %v, want %s", out["outcome"], c.outcome)
			}
			res, _ := out["result"].(string)
			for _, want := range c.says {
				if !strings.Contains(res, want) {
					t.Errorf("result %q does not say %q", res, want)
				}
			}
			cl, _ := s.Clients.Snapshot(key)
			if cl.RenewFailures != c.failures {
				t.Errorf("renew-failures %d, want %d", cl.RenewFailures, c.failures)
			}
			warned := ""
			for _, l := range strings.Split(buf.String(), "\n") {
				if strings.Contains(l, "level=WARN") {
					warned += l + "\n"
				}
			}
			if c.logged == "" && warned != "" {
				t.Errorf("warnings logged for a renewal:\n%s", warned)
			}
			if c.logged != "" && !strings.Contains(warned, "event="+c.logged) {
				t.Errorf("no %s warning logged:\n%s", c.logged, buf.String())
			}
			if c.outcome == "refused" && (cl.L4 == nil || !strings.Contains(cl.LastFailure, "refused the renewal")) {
				t.Errorf("after a NAK dhcpcd did not act on, lease %v, last failure %q: the lease is dhcpcd's and stays, and the failure is said", cl.L4, cl.LastFailure)
			}
		})
	}
}

// A DHCPv6 Renew waits for its answer too; no answer is counted (control: a renewal is not). A-5491: an address-only client (IA_NA, no delegation) whose Renew was answered was reported
// unanswered, counted and logged at warning; it is renewed here, and the same client with no Reply is
// still unanswered (the control that the fix did not make every Renew a renewal). A delegation alone and
// both together are the earlier cases.
func TestRenew6SaysWhatCameOfIt(t *testing.T) {
	shortRenewWait(t)
	key := Key("wan0", 6)
	for _, kind := range []struct{ name, addr, prefix string }{
		{"address and delegation", "2001:db8:ff::5", "2001:db8:100::"},
		{"address only", "2001:db8:ff::5", ""},
		{"delegation only", "", "2001:db8:100::"},
	} {
		bits := 56
		if kind.prefix == "" {
			bits = 0
		}
		for _, renew := range []bool{true, false} {
			var buf bytes.Buffer
			s, p := renewRig(t, slog.New(slog.NewTextHandler(&buf, nil)))
			s.Clients.Hook(hook.Message{Owner: key, Env: reply6(kind.addr, kind.prefix, bits)})
			if renew {
				p.onControl = func(string) {
					env := reply6(kind.addr, kind.prefix, bits)
					env["reason"] = "RENEW6"
					s.Clients.Hook(hook.Message{Owner: key, Env: env})
				}
			}
			buf.Reset()
			out, err := s.Action(context.Background(), dschema.DHCP6ClientPath, "renew", clientRow(t, dschema.DHCP6ClientPath), "", nil)
			if err != nil {
				t.Fatal(err)
			}
			cl, _ := s.Clients.Snapshot(key)
			want, fails := "renewed", 0
			if !renew {
				want, fails = "unanswered", 1
			}
			if out["outcome"] != want || cl.RenewFailures != fails {
				t.Errorf("%s, renewal %v: outcome %v (%v), renew-failures %d; want %s, %d", kind.name, renew, out["outcome"], out["result"], cl.RenewFailures, want, fails)
			}
			st, err := s.Status(context.Background(), *clientRow(t, dschema.DHCP6ClientPath))
			if err != nil || st["renew-failures"] != fails || (st["last-renew"] != "") != renew {
				t.Errorf("%s, renewal %v: status renew-failures %v, last-renew %q (%v); want %d, set %v", kind.name, renew, st["renew-failures"], st["last-renew"], err, fails, renew)
			}
			if warned := strings.Contains(buf.String(), "event=renew-unanswered"); warned == renew {
				t.Errorf("%s, renewal %v: renew-unanswered logged %v:\n%s", kind.name, renew, warned, buf.String())
			}
		}
	}
}

// A-5491: a Reply to a Renew or Rebind that replaced the delegation is still an answer: renewed, and the
// change is said at warning on its own. A Reply that came for another reason (a BOUND6 after a restart) is
// not taken for a Renew's answer (control).
func TestARenew6AnsweredWithANewPrefixIsAnAnswer(t *testing.T) {
	c := newTestClients(t)
	key := Key("wan0", 6)
	c.Hook(hook.Message{Owner: key, Env: reply6("2001:db8:ff::5", "2001:db8:100::", 56)})
	before, _ := c.Snapshot(key)
	env := reply6("2001:db8:ff::5", "2001:db8:200::", 56)
	env["reason"] = "BOUND6"
	c.Hook(hook.Message{Owner: key, Env: env})
	if cl, _ := c.Snapshot(key); cl.LastRenew.After(before.LastRenew) || !cl.LastRenew.IsZero() {
		t.Errorf("a BOUND6 was taken for a renewal: last renew %v", cl.LastRenew)
	}
	env = reply6("2001:db8:ff::5", "2001:db8:300::", 56)
	env["reason"] = "RENEW6"
	c.Hook(hook.Message{Owner: key, Env: env})
	if cl, _ := c.Snapshot(key); cl.LastRenew.IsZero() {
		t.Error("a Renew answered with a new delegation was not counted as answered")
	}
}

// reply builds a BOOTP reply.
func reply(op byte, mac net.HardwareAddr, cookie uint32, opts ...byte) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = op, 1, byte(len(mac))
	copy(b[28:], mac)
	binary.BigEndian.PutUint32(b[236:], cookie)
	return append(b, opts...)
}

// The watch's reader: a NAK or ACK addressed to the interface's hardware address is one, with its
// server and message. Controls: another hardware address, a request (op 1), no magic cookie, no message
// type, an option that runs past the end.
func TestParseServerReply(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0x5e, 0x10, 0, 1}
	other := net.HardwareAddr{0x02, 0, 0x5e, 0x10, 0, 2}
	src := netip.MustParseAddr("192.0.2.9")
	nak := []byte{53, 1, 6, 54, 4, 192, 0, 2, 2, 56, 5, 'n', 'o', '\x01', 'p', 'e', 255}
	for _, c := range []struct {
		name string
		b    []byte
		ok   bool
		want ServerReply
	}{
		{"a NAK", reply(2, mac, 0x63825363, nak...), true, ServerReply{Type: dhcpNAK, Server: "192.0.2.2", Message: "nope"}},
		{"an ACK with no server id: the source", reply(2, mac, 0x63825363, 53, 1, 5, 255), true, ServerReply{Type: dhcpACK, Server: "192.0.2.9"}},
		{"another hardware address", reply(2, other, 0x63825363, nak...), false, ServerReply{}},
		{"a request", reply(1, mac, 0x63825363, nak...), false, ServerReply{}},
		{"no magic cookie", reply(2, mac, 0, nak...), false, ServerReply{}},
		{"no message type", reply(2, mac, 0x63825363, 54, 4, 192, 0, 2, 2, 255), false, ServerReply{}},
		{"an option past the end", reply(2, mac, 0x63825363, 53, 1, 6, 56, 40, 'x'), false, ServerReply{}},
		{"too short", reply(2, mac, 0x63825363)[:100], false, ServerReply{}},
	} {
		got, ok := parseServerReply(c.b, mac, src)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}
