package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type sink struct {
	mu   sync.Mutex
	got  []Message
	fail error
}

func (s *sink) send(_ context.Context, d Destination, m Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.got = append(s.got, m)
	return nil
}

func (s *sink) n() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.got) }

func dest(name string) Destination {
	return Destination{Name: name, Enabled: true, MinSeverity: "warning", Digest: 5 * time.Minute, From: "box@example.net", To: []string{"ops@example.net"}}
}

func ev(kind, sev, src string, raised bool) Event {
	return Event{Kind: kind, Severity: sev, Source: src, Detail: "detail of " + kind, Raised: raised}
}

func TestSeverityAndSourceFilter(t *testing.T) {
	d := dest("a")
	d.Sources = []string{"disk"}
	for _, c := range []struct {
		e    Event
		want bool
	}{
		{ev("disk-pool:zroot", "error", "disk", true), true},
		{ev("disk-temperature:S", "warning", "disk", true), true},
		{ev("disk-x", "info", "disk", true), false},           // under the minimum
		{ev("clock-unsynced", "error", "clock", true), false}, // another source
	} {
		if got := d.Wants(c.e); got != c.want {
			t.Errorf("%+v: %v", c.e, got)
		}
	}
	d.Sources = nil
	if !d.Wants(ev("clock-unsynced", "warning", "clock", true)) {
		t.Error("no sources listed is all of them")
	}
	d.Enabled = false
	if d.Wants(ev("x", "critical", "disk", true)) {
		t.Error("a disabled destination wants nothing")
	}
}

func TestDigestJoinsAndFlappingIsOneMailOrNone(t *testing.T) {
	clk := &clock{t0}
	s := &sink{}
	n := New(s.send, clk.now)
	n.SetDestinations([]Destination{dest("ops")})
	ctx := context.Background()
	// Two different alarms in one window are one mail.
	n.Add(Event{Kind: "disk-pool:zroot", Severity: "error", Source: "disk", Detail: "degraded", Raised: true, Time: t0})
	n.Add(Event{Kind: "clock-unsynced", Severity: "warning", Source: "clock", Detail: "no source", Raised: true, Time: t0})
	n.Flush(ctx)
	if s.n() != 0 {
		t.Fatalf("sent before the window ended: %d", s.n())
	}
	clk.t = t0.Add(5 * time.Minute)
	n.Flush(ctx)
	if s.n() != 1 || !strings.Contains(s.got[0].Body, "disk-pool:zroot [error] degraded") || !strings.Contains(s.got[0].Body, "clock-unsynced") || !strings.HasPrefix(s.got[0].Subject, "[ops] 2 alarms") {
		t.Fatalf("%+v", s.got)
	}
	// A flap: raised, cleared, raised, cleared in one window, with the destination never told: nothing.
	clk.t = t0.Add(10 * time.Minute)
	for i := 0; i < 3; i++ {
		n.Add(Event{Kind: "temperature:cpu", Severity: "warning", Source: "health", Raised: true, Time: clk.t})
		n.Add(Event{Kind: "temperature:cpu", Severity: "warning", Source: "health", Raised: false, Time: clk.t})
	}
	clk.t = t0.Add(16 * time.Minute)
	n.Flush(ctx)
	if s.n() != 1 {
		t.Fatalf("a flap that ended cleared sent mail: %d", s.n())
	}
	// A flap that ends raised is one mail, not six.
	clk.t = t0.Add(20 * time.Minute)
	for i := 0; i < 3; i++ {
		n.Add(Event{Kind: "temperature:cpu", Severity: "warning", Source: "health", Raised: true, Time: clk.t})
		n.Add(Event{Kind: "temperature:cpu", Severity: "warning", Source: "health", Raised: false, Time: clk.t})
	}
	n.Add(Event{Kind: "temperature:cpu", Severity: "warning", Source: "health", Raised: true, Time: clk.t})
	clk.t = t0.Add(26 * time.Minute)
	n.Flush(ctx)
	if s.n() != 2 || !strings.HasSuffix(s.got[1].Subject, "temperature:cpu warning") {
		t.Fatalf("%d %+v", s.n(), s.got)
	}
	// Its clear is wanted, because the destination was told of the raise.
	clk.t = t0.Add(30 * time.Minute)
	n.Add(Event{Kind: "temperature:cpu", Severity: "warning", Source: "health", Raised: false, Time: clk.t})
	clk.t = t0.Add(36 * time.Minute)
	n.Flush(ctx)
	if s.n() != 3 || !strings.Contains(s.got[2].Body, "Cleared:") || !strings.HasSuffix(s.got[2].Subject, "temperature:cpu cleared") {
		t.Fatalf("%d %+v", s.n(), s.got)
	}
	// And a clear of one it never heard of is not wanted (the control for the clear above).
	n.Add(Event{Kind: "never-told", Severity: "warning", Source: "health", Raised: false, Time: clk.t})
	clk.t = t0.Add(45 * time.Minute)
	n.Flush(ctx)
	if s.n() != 3 {
		t.Errorf("a clear nobody was told of was sent: %d", s.n())
	}
}

func TestDigestZeroSendsAtOnce(t *testing.T) {
	clk := &clock{t0}
	s := &sink{}
	d := dest("now")
	d.Digest = 0
	n := New(s.send, clk.now)
	n.SetDestinations([]Destination{d})
	n.Add(Event{Kind: "x", Severity: "error", Source: "disk", Raised: true, Time: t0})
	n.Flush(context.Background())
	if s.n() != 1 {
		t.Errorf("%d", s.n())
	}
}

func TestOutageQueuesAndRetriesWithBackoff(t *testing.T) {
	clk := &clock{t0}
	s := &sink{fail: errors.New("connection refused")}
	n := New(s.send, clk.now)
	n.SetDestinations([]Destination{dest("ops")})
	ctx := context.Background()
	n.Add(Event{Kind: "disk-pool:zroot", Severity: "error", Source: "disk", Raised: true, Time: t0})
	clk.t = t0.Add(5 * time.Minute)
	n.Flush(ctx)
	st := n.Status("ops")
	if st.Queued != 1 || !strings.Contains(st.LastError, "refused") || s.n() != 0 {
		t.Fatalf("%+v", st)
	}
	// Not tried again before the back-off (1 minute), and tried after it.
	s.fail = nil
	clk.t = clk.t.Add(30 * time.Second)
	n.Flush(ctx)
	if s.n() != 0 {
		t.Fatal("tried inside the back-off")
	}
	clk.t = clk.t.Add(31 * time.Second)
	n.Flush(ctx)
	if s.n() != 1 || n.Status("ops").Queued != 0 || n.Status("ops").LastError != "" || n.Status("ops").LastSent.IsZero() {
		t.Fatalf("%d %+v", s.n(), n.Status("ops"))
	}
	// The queue is bounded, and what it drops is counted.
	s.fail = errors.New("down")
	n.MaxQueue = 2
	for i := 0; i < 4; i++ {
		clk.t = clk.t.Add(10 * time.Minute)
		n.Add(Event{Kind: fmt.Sprintf("k%d", i), Severity: "error", Source: "disk", Raised: true, Time: clk.t})
		clk.t = clk.t.Add(5 * time.Minute)
		n.Flush(ctx)
	}
	if st := n.Status("ops"); st.Queued != 2 || st.Dropped != 2 {
		t.Errorf("%+v", st)
	}
	// A destination that goes takes its queue with it.
	n.SetDestinations(nil)
	if st := n.Status("ops"); st.Queued != 0 {
		t.Errorf("%+v", st)
	}
}

// --- SMTP, on both families ---

type smtpd struct {
	ln       net.Listener
	mu       sync.Mutex
	data     []string
	rcpt     []string
	authUser string
	startTLS bool
	tlsCfg   *tls.Config
	implicit bool
}

func selfSigned(t *testing.T) *tls.Config {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.example.net"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"mail.example.net"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func startSMTP(t *testing.T, network, addr string, starttls, implicit bool) *smtpd {
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("no %s on this machine: %v", addr, err)
	}
	s := &smtpd{ln: ln, startTLS: starttls, implicit: implicit}
	if starttls || implicit {
		s.tlsCfg = selfSigned(t)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpd) serve(c net.Conn) {
	defer c.Close()
	if s.implicit {
		c = tls.Server(c, s.tlsCfg)
	}
	r := bufio.NewReader(c)
	w := func(f string, a ...any) { fmt.Fprintf(c, f+"\r\n", a...) }
	w("220 mail.example.net ESMTP")
	var rcpt []string
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(l))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			w("250-mail.example.net")
			if s.startTLS {
				if _, ok := c.(*tls.Conn); !ok {
					w("250-STARTTLS")
				}
			}
			w("250 AUTH PLAIN")
		case cmd == "STARTTLS":
			w("220 go ahead")
			c = tls.Server(c, s.tlsCfg)
			r = bufio.NewReader(c)
			w = func(f string, a ...any) { fmt.Fprintf(c, f+"\r\n", a...) }
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			b, _ := base64.StdEncoding.DecodeString(strings.Fields(l)[2])
			s.mu.Lock()
			s.authUser = strings.ReplaceAll(string(b), "\x00", "|")
			s.mu.Unlock()
			w("235 ok")
		case strings.HasPrefix(cmd, "MAIL"):
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT"):
			rcpt = append(rcpt, strings.TrimSpace(l))
			w("250 ok")
		case cmd == "DATA":
			w("354 go")
			var b strings.Builder
			for {
				ln, _ := r.ReadString('\n')
				if ln == ".\r\n" {
					break
				}
				b.WriteString(ln)
			}
			s.mu.Lock()
			s.data = append(s.data, b.String())
			s.rcpt = rcpt
			s.mu.Unlock()
			w("250 queued")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func (s *smtpd) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.data) == 0 {
		return ""
	}
	return s.data[len(s.data)-1]
}

func hostPort(ln net.Listener) (string, int) {
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscan(p, &port)
	return h, port
}

// T-NOTIFY-1.
func TestSMTPOnBothFamiliesAndSecurityModes(t *testing.T) {
	for _, fam := range []struct{ name, network, addr string }{{"IPv4", "tcp4", "127.0.0.1:0"}, {"IPv6", "tcp6", "[::1]:0"}} {
		fam := fam
		t.Run(fam.name, func(t *testing.T) {
			send := SMTP(5*time.Second, func() time.Time { return t0 })
			ctx := context.Background()
			d := dest("ops")
			// Plain, with auth, to a server that offers nothing else.
			plain := startSMTP(t, fam.network, fam.addr, false, false)
			d.Server, d.Port = hostPort(plain.ln)
			d.Security, d.User, d.Password = "none", "box", "pw"
			// The server is on the box itself: refused unless allow-local, in either family (A-3600).
			if err := send(ctx, d, Message{Subject: "s"}); err == nil || !strings.Contains(err.Error(), "allow-local") || plain.last() != "" {
				t.Fatalf("a send to the box itself without allow-local: %v (server saw %q)", err, plain.last())
			}
			d.AllowLocal = true
			if err := send(ctx, d, Message{Subject: "[ops] test\r\nBcc: evil@example.net", Body: "line one\nline two\n"}); err != nil {
				t.Fatal(err)
			}
			got := plain.last()
			if !strings.Contains(got, "Subject: [ops] test  Bcc: evil@example.net") || strings.Contains(got, "\r\nBcc:") || !strings.Contains(got, "line one\r\nline two") {
				t.Errorf("message:\n%s", got)
			}
			if plain.authUser != "|box|pw" || len(plain.rcpt) != 1 || !strings.Contains(plain.rcpt[0], "ops@example.net") {
				t.Errorf("auth %q rcpt %v", plain.authUser, plain.rcpt)
			}
			// STARTTLS wanted, server offers none: refused, nothing sent in the clear (fail closed).
			d.Security = "starttls"
			before := len(plain.data)
			if err := send(ctx, d, Message{Subject: "x", Body: "y"}); err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") || len(plain.data) != before {
				t.Errorf("a server without STARTTLS: %v", err)
			}
			// STARTTLS with a self-signed certificate: refused with the check on, accepted with it off.
			st := startSMTP(t, fam.network, fam.addr, true, false)
			d.Server, d.Port = hostPort(st.ln)
			d.User = ""
			d.CheckCert = true
			if err := send(ctx, d, Message{Subject: "x", Body: "y"}); err == nil || len(st.data) != 0 {
				t.Errorf("an unverifiable certificate was accepted: %v", err)
			}
			d.CheckCert = false
			if err := send(ctx, d, Message{Subject: "s", Body: "b"}); err != nil || len(st.data) != 1 {
				t.Errorf("starttls without the check: %v", err)
			}
			// Implicit TLS the same.
			im := startSMTP(t, fam.network, fam.addr, false, true)
			d.Server, d.Port = hostPort(im.ln)
			d.Security = "tls"
			d.CheckCert = true
			if err := send(ctx, d, Message{Subject: "x", Body: "y"}); err == nil {
				t.Error("implicit TLS, unverifiable certificate, accepted")
			}
			d.CheckCert = false
			if err := send(ctx, d, Message{Subject: "s", Body: "b"}); err != nil || len(im.data) != 1 {
				t.Errorf("implicit TLS: %v", err)
			}
		})
	}
}
