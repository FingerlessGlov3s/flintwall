//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The tool runs (A-4910 to A-4919), on the real programs, both families: a ping a caller
// watches with no count runs until stopped (T-TOOL-20); a run the caller names is interrupted by its
// name and ends with the program's own summary, as Ctrl-C (T-TOOL-21); a named run ends, its program
// with it, when its caller goes (T-TOOL-22); and traceroute's names come as each lookup answers, a slow
// one never holding the probes up, one past its timeout left out (T-TOOL-23).

const runHeader = "X-Flintwall-Run"

// T-TOOL-20: no count, watched, is continuous: the run goes past four replies with ping still running.
// The control is the same call answered whole (not streamed): it sends four and ends.
func TestToolPingWatchedIsContinuous(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			run := l.b.stream("/rest/tool/ping/action/run", obj{"address": f.host, "interval": "211ms"})
			run.wait(t, `icmp_seq=7 `, 10*time.Second)
			if strings.Contains(run.text(), "packets transmitted") || len(procs(l.b.NS, "ping", "-i 0.211", f.host)) != 1 {
				t.Fatalf("a watched ping with no count should still be going past four:\n%s", run.text())
			}
			if n := runningOf(t, l.b.Status("/tool/ping", "")); n != 1 {
				t.Fatalf("running %d", n)
			}
			run.body.Close()
			eventually(t, 5*time.Second, "the ping ends when its caller goes", func() bool {
				return len(procs(l.b.NS, "ping", "-i 0.211")) == 0
			})
			// The control: answered whole, no count is four.
			out := l.b.Action("/rest/tool/ping/action/run", obj{"address": f.host, "interval": "211ms"})
			if num(out["sent"]) != 4 || num(out["received"]) != 4 {
				t.Errorf("a ping answered whole with no count sends four: %v", out)
			}
		})
	}
}

// T-TOOL-21: a run named by its caller is interrupted by that name: ping gets SIGINT and prints its own
// summary, which the stream carries before its result, stopped. No ping is left, the name is free again,
// and a second interrupt finds nothing. Controls: before the interrupt the run goes on with no summary, and
// an interrupt for a name that is not running is refused with the run untouched.
func TestToolNamedRunInterrupt(t *testing.T) {
	l := newToolLab(t)
	for i, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			name := fmt.Sprintf("lab-interrupt-%d-0123456789", i)
			run := l.b.streamWith("/rest/tool/ping/action/run", obj{"address": f.host, "interval": "223ms"}, map[string]string{runHeader: name})
			run.wait(t, `icmp_seq=3 `, 10*time.Second)
			// Control: a name that is not running is refused, and the run goes on.
			if code, data := l.b.do("POST", "/rest/stream/not-this-one-0123456789/interrupt", "", obj{}); code != 404 {
				t.Errorf("an unknown name: %d %s", code, data)
			}
			time.Sleep(400 * time.Millisecond)
			if strings.Contains(run.text(), "packets transmitted") || len(procs(l.b.NS, "ping", "-i 0.223", f.host)) != 1 {
				t.Fatalf("the run should still be going, with no summary:\n%s", run.text())
			}
			code, data := l.b.do("POST", "/rest/stream/"+name+"/interrupt", "", obj{})
			var ans obj
			json.Unmarshal(data, &ans)
			if code != 200 || ans["interrupted"] != true {
				t.Fatalf("interrupt: %d %s", code, data)
			}
			res, _ := run.end(t, 10*time.Second)
			text := run.text()
			if res["stopped"] != true || !regexp.MustCompile(`\d+ packets transmitted, \d+ received`).MatchString(text) || !strings.Contains(text, "rtt min/avg/max") {
				t.Errorf("the interrupted run should end with ping's own summary, stopped: %v\n%s", res, text)
			}
			if num(res["received"]) < 3 {
				t.Errorf("the result keeps what came: %v", res)
			}
			eventually(t, 5*time.Second, "no ping left after the interrupt", func() bool {
				return len(procs(l.b.NS, "ping", "-i 0.223")) == 0 && runningOf(t, l.b.Status("/tool/ping", "")) == 0
			})
			if code, _ := l.b.do("POST", "/rest/stream/"+name+"/interrupt", "", obj{}); code != 404 {
				t.Errorf("a second interrupt of an ended run: %d", code)
			}
			// The name is free again: a new run takes it.
			again := l.b.streamWith("/rest/tool/ping/action/run", obj{"address": f.host, "count": 2, "interval": "223ms"}, map[string]string{runHeader: name})
			if res, _ := again.end(t, 10*time.Second); num(res["sent"]) != 2 {
				t.Errorf("the name again: %v", res)
			}
		})
	}
}

// T-TOOL-22: a named run ends with its caller: the stream closed (a window closed, a page gone), the
// ping is gone and the core counts no run. The control is the same run left alone, which keeps going
// and keeps printing.
func TestToolNamedRunEndsWithItsCaller(t *testing.T) {
	l := newToolLab(t)
	for i, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			run := l.b.streamWith("/rest/tool/ping/action/run", obj{"address": f.host, "interval": "227ms"}, map[string]string{runHeader: fmt.Sprintf("lab-close-%d-0123456789", i)})
			run.wait(t, `icmp_seq=2 `, 10*time.Second)
			before := len(strings.Split(run.text(), "\n"))
			time.Sleep(1500 * time.Millisecond)
			if after := len(strings.Split(run.text(), "\n")); after <= before || len(procs(l.b.NS, "ping", "-i 0.227", f.host)) != 1 {
				t.Fatalf("control: a run left alone should keep going (%d then %d lines)", before, after)
			}
			run.body.Close()
			eventually(t, 5*time.Second, "the ping ends when its caller goes", func() bool {
				return len(procs(l.b.NS, "ping", "-i 0.227")) == 0 && runningOf(t, l.b.Status("/tool/ping", "")) == 0
			})
			// The repeating traceroute the same way.
			tr := l.b.streamWith("/rest/tool/traceroute/action/run", obj{"address": f.host, "repeat": true, "interval": "200ms", "timeout": "500ms", "max-hops": 3}, map[string]string{runHeader: fmt.Sprintf("lab-close-tr-%d-0123456789", i)})
			tr.wait(t, `^round 3$`, 10*time.Second)
			if runningOf(t, l.b.Status("/tool/traceroute", "")) != 1 {
				t.Fatal("control: the repeat with no count should be going")
			}
			tr.body.Close()
			eventually(t, 5*time.Second, "the traceroute ends when its caller goes", func() bool {
				return runningOf(t, l.b.Status("/tool/traceroute", "")) == 0
			})
		})
	}
}

// ptrServer answers the reverse names of a few addresses, each after a delay of its own, on the router
// in the tool lab, on both families. It counts the questions.
type ptrServer struct {
	mu    sync.Mutex
	asked map[string]int
	names map[string]string
	delay map[string]time.Duration
}

func (p *ptrServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypePTR {
		q := r.Question[0].Name
		p.mu.Lock()
		p.asked[q]++
		name, d := p.names[q], p.delay[q]
		p.mu.Unlock()
		time.Sleep(d)
		if name != "" {
			m.Answer = append(m.Answer, &dns.PTR{Hdr: dns.RR_Header{Name: q, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: name})
		} else {
			m.Rcode = dns.RcodeNameError
		}
	}
	w.WriteMsg(m)
}

func (p *ptrServer) count(addr string) int {
	q, _ := dns.ReverseAddr(addr)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked[q]
}

// T-TOOL-23: traceroute's names as they come, on both families. The router's name (hop 1) answers after a
// second and the host's (hop 2) at once: hop 2's line comes soon after hop 1's (a slow name holds no probe
// up), the host's name before the router's, the router's a second after its hop, both before the result,
// which has them.
// A name slower than the timeout is left out, and the run does not wait for it past the timeout. The
// control is the same trace without use-dns: no name line and no question asked.
func TestToolTracerouteNamesAsTheyCome(t *testing.T) {
	l := newToolLabPre(t, func(b *Box) {
		conf := filepath.Join(b.dir, "resolv-test.conf")
		os.WriteFile(conf, []byte("nameserver 192.0.2.2\nnameserver 2001:db8:50::2\noptions timeout:3 attempts:1\n"), 0o644)
		b.Pre = "mount --bind " + conf + " /etc/resolv.conf"
	})
	srv := &ptrServer{asked: map[string]int{}, names: map[string]string{}, delay: map[string]time.Duration{}}
	for _, f := range toolFams {
		rq, _ := dns.ReverseAddr(f.router)
		hq, _ := dns.ReverseAddr(f.host)
		srv.names[rq], srv.names[hq] = "rt-"+f.pick("4", "6")+".example.net.", "host-"+f.pick("4", "6")+".example.net."
		srv.delay[rq] = time.Second
	}
	inNS(t, l.router, func() {
		for _, a := range []string{"192.0.2.2:53", "[2001:db8:50::2]:53"} {
			pc, err := net.ListenPacket("udp", a)
			if err != nil {
				t.Fatal(err)
			}
			s := &dns.Server{PacketConn: pc, Handler: srv}
			go s.ActivateAndServe()
			t.Cleanup(func() { s.Shutdown() })
		}
	})
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			rn, hn := "rt-"+f.pick("4", "6")+".example.net", "host-"+f.pick("4", "6")+".example.net"
			// The control first: no use-dns, no name line, nothing asked.
			run := l.b.stream("/rest/tool/traceroute/action/run", obj{"address": f.host, "queries": 2, "timeout": "2s"})
			res, _ := run.end(t, 15*time.Second)
			if res["reached"] != true || strings.Contains(run.text(), " is ") || srv.count(f.router)+srv.count(f.host) != 0 {
				t.Fatalf("without use-dns: %v %d\n%s", res, srv.count(f.router), run.text())
			}
			run = l.b.stream("/rest/tool/traceroute/action/run", obj{"address": f.host, "queries": 2, "timeout": "2s", "use-dns": true})
			hop1 := run.wait(t, `^ 1  .*`+regexp.QuoteMeta(f.router), 10*time.Second)
			hop2 := run.wait(t, `^ 2  .*`+regexp.QuoteMeta(f.host), 10*time.Second)
			rname := run.wait(t, `^    `+regexp.QuoteMeta(f.router)+` is `+regexp.QuoteMeta(rn)+`$`, 5*time.Second)
			hname := run.wait(t, `^    `+regexp.QuoteMeta(f.host)+` is `+regexp.QuoteMeta(hn)+`$`, 5*time.Second)
			res, end := run.end(t, 10*time.Second)
			if held := hop2.at.Sub(hop1.at); held > 500*time.Millisecond {
				t.Errorf("hop 2 came %s after hop 1: the router's slow name held the probes up", held)
			}
			if gap := rname.at.Sub(hop1.at); gap < 700*time.Millisecond {
				t.Errorf("the router's name came %s after its hop, for a lookup that takes a second: the slow answer is not slow", gap)
			}
			if !hname.at.Before(rname.at) || !rname.at.Before(end.Add(time.Millisecond)) {
				t.Errorf("the names should come as they answer, the host's first, both before the end")
			}
			lines := fmt.Sprint(res["lines"])
			if !strings.Contains(lines, rn) || !strings.Contains(lines, hn) {
				t.Errorf("the result should have both names: %v", res["lines"])
			}
			if srv.count(f.router) != 1 || srv.count(f.host) != 1 {
				t.Errorf("each address asked once: %d %d", srv.count(f.router), srv.count(f.host))
			}
			// A name past the timeout: left out, and the run ends near the timeout, not at the answer.
			rq, _ := dns.ReverseAddr(f.router)
			srv.mu.Lock()
			srv.delay[rq] = 5 * time.Second
			srv.mu.Unlock()
			start := time.Now()
			run = l.b.stream("/rest/tool/traceroute/action/run", obj{"address": f.host, "queries": 1, "timeout": "2s", "use-dns": true})
			run.wait(t, `^    `+regexp.QuoteMeta(f.host)+` is `, 5*time.Second)
			res, end = run.end(t, 15*time.Second)
			if took := end.Sub(start); took > 4500*time.Millisecond || strings.Contains(run.text(), rn) || strings.Contains(fmt.Sprint(res["lines"]), rn) {
				t.Errorf("a name past its timeout should be left out, the run not waiting for it (took %s):\n%s", took, run.text())
			}
			srv.mu.Lock()
			srv.delay[rq] = time.Second
			srv.mu.Unlock()
		})
	}
}
