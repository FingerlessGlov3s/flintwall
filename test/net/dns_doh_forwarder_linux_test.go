//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// dnsProbeScript sends what a test lists to a DNS server from a namespace, byte by byte, and prints
// what came back: for a "raw-udp" or "raw-tcp" case the hex it sends (a TCP case sends the 2-byte
// length itself, so a frame can lie about it), for a "query" case a real query for an A record over
// "udp" or "tcp". Each result has the milliseconds it took, the rcode and A answers of a reply, and for
// the raw cases the bytes that came back and whether the server closed the connection.
const dnsProbeScript = `
import socket, struct, sys, json, time
a = json.loads(sys.argv[1])
srv, port, wait = a['server'], a['port'], a.get('wait', 1.0)
def query(name, qid):
    q = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    for p in name.split('.'): q += bytes([len(p)]) + p.encode()
    return q + b'\x00' + struct.pack('>HH', 1, 1)
def skip(m, i):
    while True:
        l = m[i]
        if l == 0: return i + 1
        if l & 0xC0 == 0xC0: return i + 2
        i += 1 + l
def decode(m):
    if len(m) < 12: return {'short': len(m)}
    qd, an = struct.unpack('>HH', m[4:8])
    i = 12
    for _ in range(qd): i = skip(m, i) + 4
    ips = []
    for _ in range(an):
        i = skip(m, i)
        t, c, ttl, l = struct.unpack('>HHIH', m[i:i+10]); i += 10
        if t == 1 and l == 4: ips.append('.'.join(str(x) for x in m[i:i+4]))
        i += l
    return {'rcode': m[3] & 15, 'a': ips}
def tcp(payload, expect):
    s = socket.create_connection((srv, port), timeout=wait)
    s.sendall(payload)
    data, closed = b'', False
    end = time.time() + wait
    while time.time() < end:
        s.settimeout(max(0.05, end - time.time()))
        try:
            d = s.recv(65535)
        except socket.timeout:
            break
        if not d: closed = True; break
        data += d
        if expect and len(data) >= 2 and len(data) >= 2 + struct.unpack('>H', data[:2])[0]: break
    s.close()
    return data, closed
out = []
for n, c in enumerate(a['cases']):
    r = {'case': n}
    t0 = time.time()
    k = c['kind']
    try:
        if k == 'raw-udp':
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(wait)
            s.sendto(bytes.fromhex(c['hex']), (srv, port))
            try:
                d, _ = s.recvfrom(65535); r['reply'] = d.hex()
            except socket.timeout:
                r['reply'] = None
            s.close()
        elif k == 'raw-tcp':
            d, closed = tcp(bytes.fromhex(c['hex']), False)
            r['reply'], r['closed'] = d.hex(), closed
        else:
            q = query(c['name'], 0x1000 + n)
            if c['proto'] == 'udp':
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(c.get('wait', wait))
                s.sendto(q, (srv, port))
                try:
                    d, _ = s.recvfrom(65535); r.update(decode(d))
                except socket.timeout:
                    r['timeout'] = True
                s.close()
            else:
                d, closed = tcp(struct.pack('>H', len(q)) + q, True)
                if len(d) > 2: r.update(decode(d[2:]))
                else: r['timeout'] = True
    except Exception as e:
        r['error'] = str(e)
    r['ms'] = round((time.time() - t0) * 1000)
    out.append(r)
print(json.dumps(out))
`

func dnsProbe(t testing.TB, ns *NS, server string, port int, wait float64, cases ...map[string]any) []map[string]any {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"server": server, "port": port, "wait": wait, "cases": cases})
	out, err := exec.Command("ip", "netns", "exec", ns.Name, "python3", "-c", dnsProbeScript, string(b)).CombinedOutput()
	if err != nil {
		t.Fatalf("the DNS probe in %s: %v\n%s", ns.Name, err, out)
	}
	var res []map[string]any
	line := strings.TrimSpace(string(out))
	if i := strings.LastIndex(line, "\n"); i >= 0 {
		line = line[i+1:]
	}
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		t.Fatalf("the DNS probe printed %q: %v", out, err)
	}
	return res
}

func goodQuery(proto string) map[string]any {
	return map[string]any{"kind": "query", "proto": proto, "name": "www.example.com"}
}

// answered says a probe result is a NOERROR reply holding www.example.com's address.
func answered(r map[string]any) bool {
	a, _ := r["a"].([]any)
	return r["rcode"] == float64(0) && len(a) == 1 && a[0] == "192.0.2.80"
}

const (
	dohDead4 = "10.2.0.77"
	dohDead6 = "2001:db8:1002::77"
)

// dohLab is the DoH forwarder with two upstream names, both certified by one CA, on the lab's upstream
// unbound serving DoH.
func dohLab(t *testing.T) (l *dnsLab, forwarderPID func() string) {
	t.Helper()
	l = newDNSLab(t, false)
	// The upstream also answers on two addresses of its own that a test can black-hole.
	l.up.ns.IP("addr", "add", dohDead4+"/24", "dev", "e0")
	l.up.ns.IP("-6", "addr", "add", dohDead6+"/64", "dev", "e0", "nodad")
	l.b.Stop()
	dohProgram(t, l.b)
	l.b.Start()
	dir := tmpdir(t)
	ca, caKey := testCA(t, dir, "DoH Forwarder Test CA")
	crt, key := testLeaf(t, dir, "doh-up", ca, caKey, "DNS:doh1.example.net,DNS:doh2.example.net", 30)
	l.startUpstream(t, fmt.Sprintf("tls-service-key: %q\n\ttls-service-pem: %q\n\thttps-port: 443\n\thttp-endpoint: \"/dns-query\"\n\tinterface: %s@443\n\tinterface: %s@443\n\tinterface: %s@443\n\tinterface: %s@443", key, crt, l.up.addr4, l.up.addr6, dohDead4, dohDead6), "")
	x := l.b.Begin()
	caRow := x.Add("/system/certificate", obj{"name": "dohca", "source": "imported", "certificate": read(t, ca), "trusted": true})
	x.Set("/ip/dns", "", obj{"listen-address": []string{l.lan.gw4, l.lan.gw6}, "dnssec": false, "trusted-certs": []string{caRow},
		"doh-upstream": []string{"https://doh2.example.net/dns-query"}, "doh-upstream-addresses": []string{"doh2.example.net=" + l.up.addr4}})
	l.allowLAN(x)
	x.apply()
	return l, func() string { return strings.TrimSpace(read(t, filepath.Join(l.dir, "doh.pid"))) }
}

// T-DNS-25: the DoH forwarder on loopback, live. A datagram of 0 to 11 bytes, which is not DNS,
// gets no answer, and neither does a TCP frame that is shorter than a header, one that claims more
// than it sends before the sender closes, or one with a length of 0; the forwarder is the same process
// after each and a good query over UDP and over TCP is answered straight after, and through the
// box's own resolver (which sends to it) too. The good queries before are the control: it was
// answering. The forwarder listens on 127.0.0.1 alone, so this is IPv4; the upstream is reached over
// IPv4 here and over IPv6 in TestDNSOverHTTPSUpstream.
func TestDNSOverHTTPSForwarderShortInput(t *testing.T) {
	l, pid := dohLab(t)
	probe := func(cases ...map[string]any) []map[string]any {
		return dnsProbe(t, l.b.NS, "127.0.0.1", 5300, 1.0, cases...)
	}
	for i, r := range probe(goodQuery("udp"), goodQuery("tcp")) {
		if !answered(r) {
			t.Fatalf("before any short input, the forwarder's answer %d: %v", i, r)
		}
	}
	start := pid()
	for n := 0; n <= 11; n++ {
		hex := strings.Repeat("ab", n)
		res := probe(map[string]any{"kind": "raw-udp", "hex": hex}, goodQuery("udp"), goodQuery("tcp"))
		if res[0]["reply"] != nil {
			t.Errorf("a %d byte datagram was answered: %v", n, res[0])
		}
		if !answered(res[1]) || !answered(res[2]) {
			t.Errorf("after a %d byte datagram, the good queries: %v %v", n, res[1], res[2])
		}
	}
	// TCP frames: a length that agrees with a body shorter than a header, a length of 0, a length
	// that promises more than is sent before the sender closes, and the length alone.
	frames := map[string]string{"1 byte body": "0001ab", "5 byte body": "0005aabbccddee", "11 byte body": "000b" + strings.Repeat("ab", 11),
		"zero length": "0000", "promises 100, sends 4": "0064aabbccdd", "length only": "002a"}
	for name, hex := range frames {
		res := probe(map[string]any{"kind": "raw-tcp", "hex": hex}, goodQuery("tcp"), goodQuery("udp"))
		if res[0]["reply"] != "" {
			t.Errorf("TCP frame %q was answered: %v", name, res[0])
		}
		if !answered(res[1]) || !answered(res[2]) {
			t.Errorf("after the TCP frame %q, the good queries: %v %v", name, res[1], res[2])
		}
	}
	if now := pid(); now != start {
		t.Errorf("the forwarder restarted (pid %s, then %s)", start, now)
	}
	if log := read(t, filepath.Join(l.dir, "doh.log")); strings.Contains(log, "panic") {
		t.Errorf("the forwarder's log has a panic:\n%s", log)
	}
	l.control(t, "flush_zone", ".")
	for _, f := range fams {
		if a := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !a.has("192.0.2.80") {
			t.Errorf("through the box's resolver over %s: %s %v", f.name, a.status, a.records)
		}
	}
}

// T-DNS-26: two DoH upstreams, the first of them blackholed (its packets dropped, so a
// connection waits out the timeout), on each family. The query is answered by the second, and the timing
// is measured: with both up it is fast (the control), the first queries after the first goes dark each take
// about doh-upstream-timeout, and once it has failed three in a row it is left alone for
// doh-upstream-backoff, so the next query is fast again, and after the backoff it is tried once more
// in the background, by the kernel's packet count (A-2025), and no query waits for it. Queries go to the forwarder directly, so no cache answers for it.
func TestDNSOverHTTPSForwarderBlackholedUpstream(t *testing.T) {
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			l, _ := dohLab(t)
			dead := f.pick(dohDead4, dohDead6)
			x := l.b.Begin()
			x.Set("/ip/dns", "", obj{"doh-upstream": []string{"https://doh1.example.net/dns-query", "https://doh2.example.net/dns-query"},
				"doh-upstream-addresses": []string{"doh1.example.net=" + dead, "doh2.example.net=" + l.up.addr(f)},
				"doh-upstream-timeout":   "1s", "doh-upstream-backoff": "3s"})
			x.apply()
			q := func(n int) []map[string]any {
				cases := make([]map[string]any, n)
				for i := range cases {
					cases[i] = goodQuery("udp")
					cases[i]["wait"] = 5.0
				}
				return dnsProbe(t, l.b.NS, "127.0.0.1", 5300, 5.0, cases...)
			}
			out, err := l.b.NS.Try("kdig", "+https=/dns-query", "+tls-ca="+l.dir+"/tls/ca.crt", "+tls-hostname=doh1.example.net", "+time=3", "+retry=0", "+short", "@"+dead, "www.example.com", "A")
			if err != nil || strings.TrimSpace(out) != "192.0.2.80" {
				t.Fatalf("the first upstream, before it is black-holed, does not answer DoH at %s: %v %q", dead, err, out)
			}
			// The control: both upstreams up, the first answering too, so no query waits a timeout.
			for i, r := range q(3) {
				if !answered(r) || num(r["ms"]) > 800 {
					t.Errorf("both up, query %d: %v", i, r)
				}
			}
			if log := read(t, filepath.Join(l.dir, "doh.log")); strings.Contains(log, "left alone") || strings.Contains(log, "no DoH upstream") {
				t.Errorf("an upstream failed with both up: %s", log)
			}
			// The first goes dark: its packets are dropped.
			bh := func(rule string) {
				l.up.ns.Run("nft", "add", "table", "inet", "bh")
				l.up.ns.Run("nft", "add", "chain", "inet", "bh", "in", "{ type filter hook input priority 0 ; }")
				l.up.ns.Run("nft", "add", "rule", "inet", "bh", "in", rule, "counter", "drop")
			}
			bh(f.pick("ip", "ip6") + " daddr " + dead)
			t.Cleanup(func() { l.up.ns.Try("nft", "delete", "table", "inet", "bh") })
			var ms []int
			for i, r := range q(4) {
				ms = append(ms, num(r["ms"]))
				if !answered(r) {
					t.Errorf("with the first upstream blackholed, query %d was not answered by the second: %v", i, r)
				}
			}
			t.Logf("%s: the four queries after the first upstream went dark took %v ms (timeout 1000)", f.name, ms)
			for i := 0; i < 3; i++ {
				if ms[i] < 900 || ms[i] > 2500 {
					t.Errorf("query %d took %v ms, about doh-upstream-timeout (1000) was expected", i, ms[i])
				}
			}
			if ms[3] > 500 {
				t.Errorf("after three failures the dead upstream should be left alone, and query 3 took %v ms", ms[3])
			}
			// What reached the dead upstream, from the kernel's own counter on the drop rule (the box's word is
			// not used): every try of it, whatever the query was, is a packet there.
			sent := func() int {
				t.Helper()
				m := regexp.MustCompile(`packets (\d+)`).FindStringSubmatch(l.up.ns.Run("nft", "list", "chain", "inet", "bh", "in"))
				if m == nil {
					t.Fatalf("no packet counter on the drop rule")
				}
				n, _ := strconv.Atoi(m[1])
				return n
			}
			before := sent()
			// The backoff (3 s) ends: the dead upstream is tried again, but in the background (the probe is
			// not on the asker's way when a healthy upstream is there to answer), so no query is delayed by it.
			time.Sleep(3500 * time.Millisecond)
			r := q(2)
			t.Logf("%s: after the backoff: %v ms and %v ms", f.name, r[0]["ms"], r[1]["ms"])
			for i := range r {
				if !answered(r[i]) || num(r[i]["ms"]) > 500 {
					t.Errorf("after the backoff, query %d was delayed or not answered (the probe must not be on its way): %v", i, r[i])
				}
			}
			// The probe takes a timeout (1 s) to fail. Then it was tried, once: packets reached the dead upstream,
			// and nothing more goes to it for the new backoff (the control: the same queries find it left alone).
			time.Sleep(1500 * time.Millisecond)
			tried := sent()
			t.Logf("%s: packets to the dead upstream: %d before the backoff ended, %d after its probe", f.name, before, tried)
			if tried <= before {
				t.Errorf("after the backoff the dead upstream was not tried: %d packets before, %d after", before, tried)
			}
			for i, r := range q(3) {
				if !answered(r) || num(r["ms"]) > 500 {
					t.Errorf("in the new backoff, query %d: %v", i, r)
				}
			}
			if now := sent(); now != tried {
				t.Errorf("the dead upstream was sent %d more packets inside its new backoff", now-tried)
			}
			// And the backoff after that ends too: it is tried once more, still without delaying a query. A query
			// is asked every half second for up to 8 s (the backoff is 3 s, and the probe's timeout 1 s), each
			// of them answered at once, until the dead upstream has been sent something again.
			var retried bool
			for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline) && !retried; {
				time.Sleep(500 * time.Millisecond)
				if r := q(1); !answered(r[0]) || num(r[0]["ms"]) > 500 {
					t.Errorf("after the second backoff: %v", r[0])
				}
				retried = sent() > tried
			}
			if !retried {
				t.Errorf("the dead upstream was not tried again within 8 s: %d packets, still", sent())
			}
		})
	}
}
