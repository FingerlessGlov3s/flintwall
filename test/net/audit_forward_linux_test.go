//go:build linux

package nettest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// T-AUDIT-1: the audit log forwarded to a collector through the real core and the real flintwall-logd,
// on IPv4 and on IPv6. The collector checks what it is sent on its own terms, as an auditor would:
// the records arrive in order, none twice, none missing, each holding the hash of the one before. The
// numbers it expects come from the audit log's own status, which is the other side of the comparison.
// The collectors are on the loopback of the test process (the same as the logging tests), not the
// documentation addresses.

type auditCollector struct {
	t    *testing.T
	l    net.Listener
	addr string
	mu   sync.Mutex
	recs []auditRec
	// unparsed holds messages that were not an audit record, for the failure message.
	unparsed []string
	conns    []net.Conn
}

func (c *auditCollector) unparsedHead() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.unparsed) > 2 {
		return c.unparsed[:2]
	}
	return c.unparsed
}

type auditRec struct {
	Seq  int64  `json:"seq"`
	Prev string `json:"prev-hash"`
	Hash string `json:"hash"`
	Evt  string `json:"event"`
}

// newAuditCollector listens (on addr when given, so a stopped one can come back at the same port) and
// reads octet-counted syslog messages, keeping the JSON record in each.
func newAuditCollector(t *testing.T, network, addr string) *auditCollector {
	t.Helper()
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	c := &auditCollector{t: t, l: l, addr: l.Addr().String()}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c.mu.Lock()
			c.conns = append(c.conns, conn)
			c.mu.Unlock()
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for {
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					size, _ := strconv.Atoi(strings.TrimSpace(n))
					buf := make([]byte, size)
					if _, err := io.ReadFull(r, buf); err != nil {
						return
					}
					msg := string(buf)
					i := strings.Index(msg, "{")
					if i < 0 {
						continue
					}
					var rec auditRec
					if json.NewDecoder(strings.NewReader(msg[i:])).Decode(&rec) != nil || rec.Seq == 0 {
						c.mu.Lock()
						c.unparsed = append(c.unparsed, msg)
						c.mu.Unlock()
						continue
					}
					c.mu.Lock()
					c.recs = append(c.recs, rec)
					c.mu.Unlock()
				}
			}()
		}
	}()
	return c
}

func (c *auditCollector) port() int {
	_, p, _ := net.SplitHostPort(c.addr)
	return atoi(p)
}

func (c *auditCollector) host() string {
	h, _, _ := net.SplitHostPort(c.addr)
	return h
}

func (c *auditCollector) stop() {
	c.l.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range c.conns {
		k.Close()
	}
}

func (c *auditCollector) snapshot() []auditRec {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]auditRec(nil), c.recs...)
}

// check says what is wrong with what the collector holds: a repeat, a gap, a broken link, or a first
// record that is not first (above). Nothing wrong gives "".
func (c *auditCollector) check() string {
	recs := c.snapshot()
	for i := 1; i < len(recs); i++ {
		switch {
		case recs[i].Seq == recs[i-1].Seq:
			return fmt.Sprintf("record %d arrived twice", recs[i].Seq)
		case recs[i].Seq != recs[i-1].Seq+1:
			return fmt.Sprintf("record %d came after %d", recs[i].Seq, recs[i-1].Seq)
		case recs[i].Prev != recs[i-1].Hash:
			return fmt.Sprintf("record %d does not hold the hash of record %d", recs[i].Seq, recs[i-1].Seq)
		}
	}
	return ""
}

func auditChange(b *Box, tag string, n int) {
	b.t.Helper()
	for i := 0; i < n; i++ {
		b.One("/system/user/group", obj{"name": fmt.Sprintf("%s%03d", tag, i), "comment": "audit forward test"})
	}
}

func TestAuditForwardingOverBothFamilies(t *testing.T) {
	requireLab(t)
	b := newBox(t, "auditfwd")
	startLogd(t, b)
	b.Start()
	for _, fam := range []struct{ name, network, addr string }{{"IPv4", "tcp4", "127.0.0.1:0"}, {"IPv6", "tcp6", "[::1]:0"}} {
		fam := fam
		t.Run(fam.name, func(t *testing.T) {
			col := newAuditCollector(t, fam.network, fam.addr)
			action := "fwd" + strings.ToLower(fam.name)
			tag := strings.ToLower(fam.name[:4])
			// Control: changes made before forwarding is set reach the collector never.
			auditChange(b, tag+"a", 3)
			time.Sleep(time.Second)
			if n := len(col.snapshot()); n != 0 {
				t.Fatalf("control: the collector heard %d records before forwarding was set", n)
			}
			x := b.Begin()
			x.Add(logAction, obj{"name": action, "target": "remote", "remote": col.host(), "remote-port": col.port(), "remote-protocol": "tcp", "queue-to-disk": true})
			x.Set("/system/logging/audit", "", obj{"forward-action": action})
			x.Commit()
			auditChange(b, tag+"b", 100)
			time.Sleep(8 * time.Second)
			t.Logf("audit status: %v; logging action status: %v; collector holds %d, unparsed %q", b.Status("/system/logging/audit", ""), b.Status(logAction, action), len(col.snapshot()), col.unparsedHead())
			if lg := b.Log(); len(lg) > 3000 {
				t.Logf("daemon output (tail): %s", lg[len(lg)-3000:])
			} else {
				t.Logf("daemon output: %s", lg)
			}
			last := func() int64 { return int64(num(b.Status("/system/logging/audit", "")["last-seq"])) }
			eventually(t, 60*time.Second, "100 changes at the collector", func() bool {
				recs := col.snapshot()
				return len(recs) > 0 && recs[len(recs)-1].Seq == last() && num(b.Status("/system/logging/audit", "")["forwarded-seq"]) == int(last())
			})
			if msg := col.check(); msg != "" {
				t.Fatalf("the collector: %s", msg)
			}
			if recs := col.snapshot(); len(recs) < 100 {
				t.Fatalf("only %d records for 100 changes", len(recs))
			}
			if st := b.Status("/system/logging/audit", ""); st["forward-state"] != "current" {
				t.Errorf("status after catching up: %v", st)
			}
			// An outage: the collector stops, changes go on, the status says forwarding is not current,
			// and when it is back at the same port every record missing is sent, once, in order.
			before := len(col.snapshot())
			col.stop()
			auditChange(b, tag+"c", 10)
			eventually(t, 30*time.Second, "the logging action reporting the collector unreachable", func() bool {
				return b.Status(logAction, action)["connected"] == false
			})
			if n := len(col.snapshot()); n != before {
				t.Fatalf("the stopped collector heard %d more records", n-before)
			}
			again := newAuditCollector(t, fam.network, col.addr)
			again.mu.Lock()
			again.recs = col.snapshot()
			again.mu.Unlock()
			eventually(t, 60*time.Second, "the resend after the outage", func() bool {
				recs := again.snapshot()
				return recs[len(recs)-1].Seq == last() && b.Status("/system/logging/audit", "")["forward-state"] == "current"
			})
			if msg := again.check(); msg != "" {
				t.Fatalf("after the outage: %s", msg)
			}
			if got := len(again.snapshot()) - before; got < 10 {
				t.Errorf("%d records after the outage, want at least the 10 changes", got)
			}
		})
	}
}
