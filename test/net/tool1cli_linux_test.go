//go:build linux

package nettest

import (
	"bytes"
	"net"
	"regexp"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"flintwall.org/flintwall/internal/cli"
)

// T-TOOL-30: the tools as commands (A-5500) on the real programs, through the CLI as an operator types it, both
// families. /tool/ping <address> and /ping address=<address> run ping to that address, /tool/traceroute <address>
// walks to it, and /tool/dns-lookup <name> asks a server: each result is read from the program's own output (the
// replies' source, the hop that answered, the record), which is what the target given decides. The controls: a
// ping to an address nothing answers gets no reply, so a pass is not a reply from anywhere; a table's verb and the
// bare path run nothing, with exit 2, and no ping is left in the box's namespace.
func TestToolCLICommandForms(t *testing.T) {
	l := newToolLab(t)
	l.mainRoutes(true)
	// A server for the lookup, in the router's namespace on both families: www.lab.example has one A and one AAAA.
	inNS(t, l.router, func() {
		mux := dns.NewServeMux()
		mux.HandleFunc("lab.example.", func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			q := r.Question[0]
			switch {
			case strings.EqualFold(q.Name, "www.lab.example.") && q.Qtype == dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.77")})
			case strings.EqualFold(q.Name, "www.lab.example.") && q.Qtype == dns.TypeAAAA:
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::77")})
			}
			w.WriteMsg(m)
		})
		for _, a := range []string{"192.0.2.2:53", "[2001:db8:50::2]:53"} {
			pc, err := net.ListenPacket("udp", a)
			if err != nil {
				t.Fatal(err)
			}
			s := &dns.Server{PacketConn: pc, Handler: mux}
			go s.ActivateAndServe()
			t.Cleanup(func() { s.Shutdown() })
		}
	})
	var out, errb bytes.Buffer
	c, err := cli.New(cli.Options{Socket: l.b.socket, Stdout: &out, Stderr: &errb, Stdin: strings.NewReader("")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	run := func(line string) (string, string, int) {
		out.Reset()
		errb.Reset()
		err := c.Run(line)
		if err != nil {
			errb.WriteString(err.Error())
		}
		return out.String(), errb.String(), cli.CodeOf(err)
	}
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			for _, line := range []string{
				"/tool/ping " + f.host + " count=2 interval=200ms",
				"/ping address=" + f.host + " count=2 interval=200ms",
				"/tool/ping run " + f.host + " count=2 interval=200ms",
			} {
				o, e, code := run(line)
				if code != 0 || !strings.Contains(o, "2 packets transmitted, 2 received") || !strings.Contains(o, "from "+f.host) {
					t.Errorf("%s: exit %d\n%s%s", line, code, o, e)
				}
			}
			// Control: the address given is the one pinged; nothing answers this one.
			if o, e, _ := run("/tool/ping " + f.dead + " count=1 timeout=1s"); !strings.Contains(o, "1 packets transmitted, 0 received") {
				t.Errorf("a dead address got a reply:\n%s%s", o, e)
			}
			for _, line := range []string{"/tool/traceroute " + f.host + " queries=1 timeout=2s", "/traceroute address=" + f.host + " queries=1 timeout=2s"} {
				o, e, code := run(line)
				if code != 0 || !regexp.MustCompile(`(?m)^ 1  +`+regexp.QuoteMeta(f.router)+` `).MatchString(o) || !regexp.MustCompile(`(?m)^ 2  +`+regexp.QuoteMeta(f.host)+` `).MatchString(o) {
					t.Errorf("%s: exit %d\n%s%s", line, code, o, e)
				}
			}
			for _, c := range []struct{ line, want string }{
				{"/tool/dns-lookup www.lab.example type=AAAA server=" + f.router, "2001:db8::77"},
				{"/dns-lookup www.lab.example server=" + f.router, "192.0.2.77"},
				{"/tool/dns-lookup name=www.lab.example type=A server=" + f.router, "192.0.2.77"},
			} {
				o, e, code := run(c.line)
				if code != 0 || !strings.Contains(o, "NOERROR") || !strings.Contains(o, c.want) {
					t.Errorf("%s: exit %d\n%s%s", c.line, code, o, e)
				}
			}
			// A table's verb and the bare path run nothing.
			for _, line := range []string{"/tool/ping print", "/tool/ping set count=1", "/tool/traceroute monitor", "/tool/dns-lookup get"} {
				if _, e, code := run(line); code != cli.ExitUsage || !strings.Contains(e, " takes ") {
					t.Errorf("%s: exit %d %s", line, code, e)
				}
			}
			if _, e, code := run("/tool/ping"); code != cli.ExitUsage || !strings.Contains(e, "usage: /tool/ping <address>") {
				t.Errorf("the bare path: exit %d %s", code, e)
			}
			if p := procs(l.b.NS, "ping"); len(p) != 0 {
				t.Errorf("pings left: %v", p)
			}
		})
	}
}
