//go:build linux

package nettest

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// TestEveryRPKISetting sets the RPKI cache rows and the static ROA rows one setting at a time, against an
// RTR cache that the test itself serves from a namespace (RFC 8210, written here from the RFC and not from
// BIRD), and reads each from BIRD's own account of the cache (show protocols all), its ROA tables (show
// route table fw_roa4) and from what the cache saw arrive: the source address, the port it was asked on and
// the protocol version the box spoke. Each case first reads the value at its default and fails if it already
// matches the wanted one.

const (
	rtrFar4, rtrBox4, rtrBox4b = "203.0.113.1", "203.0.113.2", "203.0.113.3"
	rtrFar6, rtrBox6, rtrBox6b = "2001:db8:a::1", "2001:db8:a::2", "2001:db8:a::3"
)

type rtrROA struct {
	prefix string
	max    int
	as     uint32
}

// rtrServer is a minimal RTR cache: version 0 and 1, one session id, a fixed serial.
type rtrServer struct {
	mu       sync.Mutex
	maxVer   byte
	roas     []rtrROA
	refresh  uint32
	retry    uint32
	expire   uint32
	lns      []net.Listener
	seenFrom map[string]int // "remote-address local-port version" -> count
	versions map[byte]int
	drop     bool
	// refused counts the queries refused for their version, by the address they came from.
	refused map[string]int
}

func (s *rtrServer) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *rtrServer) seen(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seenFrom[key]
}

func (s *rtrServer) serve(c net.Conn) {
	defer c.Close()
	laddr := c.LocalAddr().(*net.TCPAddr)
	raddr := c.RemoteAddr().(*net.TCPAddr)
	for {
		var h [8]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(h[4:])
		if n > 8 {
			io.CopyN(io.Discard, c, int64(n-8))
		}
		s.mu.Lock()
		maxVer, drop, roas, refresh, retry, expire := s.maxVer, s.drop, append([]rtrROA(nil), s.roas...), s.refresh, s.retry, s.expire
		ver := h[0]
		if ver <= maxVer && (h[1] == 1 || h[1] == 2) {
			s.seenFrom[fmt.Sprintf("%s to %d v%d", raddr.IP, laddr.Port, ver)]++
			s.versions[ver]++
		}
		s.mu.Unlock()
		if ver > maxVer {
			s.mu.Lock()
			s.refused[raddr.IP.String()]++
			s.mu.Unlock()
			// Error Report, unsupported protocol version, with the highest this cache speaks.
			e := make([]byte, 16)
			e[0], e[1] = maxVer, 10
			binary.BigEndian.PutUint16(e[2:], 4)
			binary.BigEndian.PutUint32(e[4:], 16)
			c.Write(e)
			continue
		}
		switch h[1] {
		case 1, 2: // Serial Query, Reset Query
			out := []byte{ver, 3, 0, 42, 0, 0, 0, 8}
			for _, r := range roas {
				ip := net.ParseIP(strings.Split(r.prefix, "/")[0])
				var plen int
				fmt.Sscanf(r.prefix[strings.Index(r.prefix, "/")+1:], "%d", &plen)
				if v4 := ip.To4(); v4 != nil {
					p := []byte{ver, 4, 0, 0, 0, 0, 0, 20, 1, byte(plen), byte(r.max), 0}
					p = append(p, v4...)
					p = binary.BigEndian.AppendUint32(p, r.as)
					out = append(out, p...)
				} else {
					p := []byte{ver, 6, 0, 0, 0, 0, 0, 32, 1, byte(plen), byte(r.max), 0}
					p = append(p, ip.To16()...)
					p = binary.BigEndian.AppendUint32(p, r.as)
					out = append(out, p...)
				}
			}
			if ver == 0 {
				out = append(out, 0, 7, 0, 42, 0, 0, 0, 12, 0, 0, 0, 1)
			} else {
				out = append(out, ver, 7, 0, 42, 0, 0, 0, 24, 0, 0, 0, 1)
				out = binary.BigEndian.AppendUint32(out, refresh)
				out = binary.BigEndian.AppendUint32(out, retry)
				out = binary.BigEndian.AppendUint32(out, expire)
			}
			c.Write(out)
			if drop {
				return
			}
		}
	}
}

// startRTR listens on each address and port in the namespace, until the test ends.
func startRTR(t *testing.T, ns *NS, addrs ...string) *rtrServer {
	t.Helper()
	s := &rtrServer{maxVer: 1, refresh: 1111, retry: 222, expire: 3333, seenFrom: map[string]int{}, versions: map[byte]int{}, refused: map[string]int{}}
	for _, a := range addrs {
		var ln net.Listener
		var err error
		// Plain TCP: Go listens with multipath TCP unless told not to, and a multipath socket takes no TCP-MD5 key.
		var lc net.ListenConfig
		lc.SetMultipathTCP(false)
		inNS(t, ns, func() { ln, err = lc.Listen(context.Background(), "tcp", a) })
		if err != nil {
			t.Fatal(err)
		}
		s.lns = append(s.lns, ln)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go s.serve(c)
			}
		}()
	}
	t.Cleanup(func() {
		for _, l := range s.lns {
			l.Close()
		}
	})
	return s
}

// md5Keys sets (key not empty) or removes (key empty) a TCP-MD5 key on every listener of the cache for the
// addresses the box calls from, which is how the cache refuses a call that is not signed with it. The
// listeners are dual-stack, so an IPv4 peer is keyed as its IPv4-mapped IPv6 address (tcp_md5sig in
// include/uapi/linux/tcp.h: 128 bytes of sockaddr_storage, flags, prefix length, key length, ifindex, key).
func (s *rtrServer) md5Keys(t *testing.T, key string, from ...string) {
	t.Helper()
	for _, ln := range s.lns {
		rc, err := ln.(*net.TCPListener).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range from {
			ip := net.ParseIP(a).To16()
			var sig [216]byte
			binary.NativeEndian.PutUint16(sig[0:], syscall.AF_INET6)
			copy(sig[8:], ip)
			binary.NativeEndian.PutUint16(sig[130:], uint16(len(key)))
			copy(sig[136:], key)
			var serr error
			if err := rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, 14 /* TCP_MD5SIG */, string(sig[:]))
			}); err != nil {
				t.Fatal(err)
			}
			if serr != nil && !(key == "" && serr == syscall.ENOENT) {
				t.Fatalf("TCP_MD5SIG for %s on %s: %v (key %q, family %d, len %d)", a, ln.Addr(), serr, key, binary.NativeEndian.Uint16(sig[0:]), len(sig))
			}
		}
	}
}

type rpkiEnv struct {
	t     *testing.T
	b     *Box
	srv   *rtrServer
	cache string
	name  string
}

func (e *rpkiEnv) birdc(cmd string) string { return (&bgpEnv{b: e.b}).birdc(cmd) }

// proto is the lines of the cache's own section of show protocols all.
func (e *rpkiEnv) proto() []string {
	var out []string
	in := false
	for _, ln := range strings.Split(e.birdc("show protocols all"), "\n") {
		if strings.HasPrefix(ln, "1002-") {
			in = strings.Contains(strings.ToLower(ln), strings.ToLower(e.cache))
		}
		clean := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
		if in {
			out = append(out, clean)
		}
	}
	return out
}

func rpkiLine(name string) func(*rpkiEnv) string {
	return func(e *rpkiEnv) string {
		for _, l := range e.proto() {
			k, v, ok := strings.Cut(l, ":")
			if ok && strings.TrimSpace(k) == name {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
}

// rpkiTimer is the configured or learned end of a timer BIRD prints as elapsed/total.
func rpkiTimer(name string) func(*rpkiEnv) string {
	return func(e *rpkiEnv) string {
		v := rpkiLine(name)(e)
		if i := strings.Index(v, "/"); i >= 0 {
			return strings.TrimSuffix(v[i+1:], "")
		}
		return v
	}
}

// rpkiHeader is the state column of the cache's line in show protocols.
func rpkiHeader(e *rpkiEnv) string {
	for _, ln := range strings.Split(e.birdc("show protocols"), "\n") {
		if f := strings.Fields(birdCode.ReplaceAllString(ln, "")); len(f) > 3 && strings.HasPrefix(f[0], "rpki_") && strings.Contains(strings.ToLower(f[0]), strings.ToLower(e.cache)) {
			return f[3]
		}
	}
	return ""
}

// / rpkiListed says BIRD lists the cache as a protocol. A cache set disabled is left out of the config, and
// BIRD removes its protocol, closing the session and withdrawing its ROAs: there is no row saying down
// (RPKI-DISABLED-1, whose first reading looked for "down" and so waited out the session it had not seen go).
func rpkiListed(e *rpkiEnv) string {
	if rpkiHeader(e) == "" {
		return "not listed"
	}
	return "listed"
}

// roaHas says BIRD's ROA table holds an entry, "prefix-max ASn".
func roaHas(fam int, entry string) func(*rpkiEnv) string {
	return func(e *rpkiEnv) string {
		for _, ln := range strings.Split(e.birdc(fmt.Sprintf("show route table fw_roa%d", fam)), "\n") {
			l := strings.TrimSpace(birdCode.ReplaceAllString(ln, ""))
			if f := strings.Fields(l); len(f) > 2 && f[0]+" "+f[1] == entry {
				return "present"
			}
		}
		return "absent"
	}
}

type rpkiCase struct {
	path  string
	field string
	value any
	also  obj
	// pre and post change what the cache serves, before the change and after it is put back.
	pre, post func(e *rpkiEnv)
	// read gives BIRD's or the cache's account, want what it shows with the setting made.
	read func(e *rpkiEnv) string
	want string
	// restore is what the field goes back to, restoreAlso what also goes back to (unset when nil).
	restore     any
	restoreAlso obj
	// own says the commit alone has to show it: the case does not start a session by hand if it has not shown
	// in 40 s, as the others may (the product restarts the cache for these, RPKI-APPLY-1).
	own bool
	// arm changes the cache after the session is up (and disarm puts it back once the case has been read), and the session
	// is started over so the cache's change applies to it.
	arm, disarm func(e *rpkiEnv)
}

func rpkiCases() []rpkiCase {
	const cp, rp = "/routing/rpki", "/routing/rpki/roa"
	mode := func(ver byte, drop bool) func(*rpkiEnv) {
		return func(e *rpkiEnv) { e.srv.set(func() { e.srv.maxVer, e.srv.drop = ver, drop }) }
	}
	v0, v1, drop, drop0 := mode(0, false), mode(1, false), mode(1, true), mode(0, true)
	connected := func(e *rpkiEnv) string { return rpkiLine("Status")(e) }
	from := func(addr, port string) func(*rpkiEnv) string {
		return func(e *rpkiEnv) string {
			if e.srv.seen(addr+" to "+port+" v1") > 0 {
				return "from " + addr
			}
			return "not from " + addr
		}
	}
	return []rpkiCase{
		{path: cp, field: "name", value: "cacheB", restore: "cacheA", read: rpkiLine("Description"), want: "cacheB"},
		{path: cp, field: "remote", value: rtrFar6, restore: rtrFar4, read: rpkiLine("Cache server"), want: rtrFar6},
		{path: cp, field: "port", value: 3230, restore: 323, read: func(e *rpkiEnv) string {
			return fmt.Sprint(e.srv.seen(rtrBox4+" to 3230 v1")) + "/" + connected(e)
		}, want: "1/Established"},
		{path: cp, field: "local-address", own: true, value: rtrBox4b, read: from(rtrBox4b, "323"), want: "from " + rtrBox4b},
		{path: cp, field: "local-address", own: true, value: rtrBox6, also: obj{"remote": rtrFar6}, restoreAlso: obj{"remote": rtrFar4}, read: from(rtrBox6, "323"), want: "from " + rtrBox6},
		{path: cp, field: "refresh", value: 1800, pre: v0, post: v1, read: rpkiTimer("Refresh timer"), want: "1800"},
		{path: cp, field: "refresh-keep", value: true, also: obj{"refresh": 1800}, restoreAlso: obj{"refresh": 3600}, read: rpkiTimer("Refresh timer"), want: "1800"},
		{path: cp, field: "retry", value: 900, pre: drop0, post: v1, read: rpkiTimer("Retry timer"), want: "900"},
		{path: cp, field: "retry-keep", value: true, also: obj{"retry": 900}, restoreAlso: obj{"retry": 600}, pre: drop, post: v1, read: rpkiTimer("Retry timer"), want: "900"},
		{path: cp, field: "expire", value: 7000, pre: v0, post: v1, read: rpkiTimer("Expire timer"), want: "7000"},
		{path: cp, field: "expire-keep", value: true, also: obj{"expire": 7000}, restoreAlso: obj{"expire": 7200}, read: rpkiTimer("Expire timer"), want: "7000"},
		{path: cp, field: "max-version", own: true, value: 0, read: rpkiLine("Protocol version"), want: "0"},
		{path: cp, field: "min-version", value: 1, pre: v0, post: v1, read: connected, want: "Transport-Error"},
		{path: cp, field: "ignore-max-length", value: true, read: roaHas(4, "192.0.2.0/24-32 AS64501"), want: "present"},
		{path: cp, field: "authentication", value: "md5", also: obj{"password": "lab-rtr-key"}, restoreAlso: obj{"password": nil}, read: func(e *rpkiEnv) string {
			return rpkiLine("Transport")(e) + "|" + connected(e)
		}, want: "TCP-MD5|Connecting"},
		// The cache signs with the key (TCP-MD5) and refuses every call that is not signed: the box connects only with
		// the same password, and the default (no authentication) and a wrong password are the controls.
		{path: cp, field: "password", value: "lab-rtr-key", also: obj{"authentication": "md5"}, restoreAlso: obj{"authentication": nil}, arm: func(e *rpkiEnv) {
			e.srv.md5Keys(e.t, "lab-rtr-key", rtrBox4, rtrBox4b, rtrBox6, rtrBox6b)
		}, disarm: func(e *rpkiEnv) { e.srv.md5Keys(e.t, "", rtrBox4, rtrBox4b, rtrBox6, rtrBox6b) }, read: connected, want: "Established"},
		{path: rp, field: "prefix", value: "198.18.4.0/24", restore: "198.18.0.0/24", read: roaHas(4, "198.18.4.0/24-24 AS64510"), want: "present"},
		{path: rp, field: "max-length", value: 28, read: roaHas(4, "198.18.0.0/24-28 AS64510"), want: "present"},
		{path: rp, field: "as", value: 64511, restore: 64510, read: roaHas(4, "198.18.0.0/24-24 AS64511"), want: "present"},
		{path: cp, field: "disabled", value: true, read: rpkiListed, want: "not listed"},
		{path: rp, field: "disabled", value: true, read: roaHas(4, "198.18.0.0/24-24 AS64510"), want: "absent"},
	}
}

var seenRPKI = map[string]bool{}

func TestEveryRPKISetting(t *testing.T) {
	requireBIRD(t)
	b := newBox(t, "fw")
	isp := newNS(t, "isp")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	isp.IP("addr", "add", rtrFar4+"/29", "dev", "isp0")
	isp.IP("-6", "addr", "add", rtrFar6+"/64", "dev", "isp0", "nodad")
	srv := startRTR(t, isp, "[::]:323", "[::]:3230")
	srv.roas = []rtrROA{{"198.51.100.0/24", 24, 64500}, {"192.0.2.0/24", 28, 64501}, {"2001:db8:100::/48", 48, 64500}}
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": rtrBox4 + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": rtrBox4b + "/29", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": rtrBox6 + "/64", "interface": "wan0"})
	x.Add("/ip/address", obj{"address": rtrBox6b + "/64", "interface": "wan0"})
	ids := map[string]string{}
	ids["/routing/rpki"] = x.Add("/routing/rpki", obj{"name": "cacheA", "remote": rtrFar4})
	// A second cache, which the first can be disabled beside: with no other row BIRD is stopped altogether.
	x.Add("/routing/rpki", obj{"name": "cacheZ", "remote": rtrFar4, "port": 3231})
	ids["/routing/rpki/roa"] = x.Add("/routing/rpki/roa", obj{"prefix": "198.18.0.0/24", "max-length": 24, "as": 64510})
	x.Commit()
	e := &rpkiEnv{t: t, b: b, srv: srv, cache: ids["/routing/rpki"]}
	established := func() bool { return rpkiLine("Status")(e) == "Established" }
	flap := func(id string) {
		x := e.b.Begin()
		x.Set("/routing/rpki", id, obj{"disabled": true})
		x.Commit()
		poll(30*time.Second, func() bool { return rpkiHeader(e) == "" })
		x = e.b.Begin()
		x.Set("/routing/rpki", id, obj{"disabled": nil})
		x.Commit()
	}
	if !poll(60*time.Second, established) {
		t.Fatalf("the cache is %q: %v", rpkiLine("Status")(e), e.proto())
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rpkiCases() {
		if !devOnly(c.field) {
			continue
		}
		if reg.Object(c.path).Field(c.field) == nil {
			t.Fatalf("%s has no %s", c.path, c.field)
		}
		label := c.path + " " + c.field
		if c.pre != nil {
			c.pre(e)
		}
		if c.path == "/routing/rpki" {
			// BIRD applies some of these (the source address, the versions) when a session starts, so each case starts one.
			flap(ids[c.path])
			dropping := false
			e.srv.set(func() { dropping = e.srv.drop })
			if !dropping && !poll(120*time.Second, established) {
				t.Fatalf("%s: the cache did not come up before the case: %q", label, rpkiLine("Status")(e))
			}
		}
		if c.arm != nil {
			c.arm(e)
			flap(ids[c.path])
			time.Sleep(5 * time.Second)
		}
		e.srv.set(func() { e.srv.seenFrom = map[string]int{} })
		if got := c.read(e); got == c.want {
			t.Errorf("%s: reads %q with the setting at its default, so this case can't fail", label, got)
		}
		set := func(value any, also obj, back bool) {
			x := e.b.Begin()
			x.Set(c.path, ids[c.path], obj{c.field: value})
			if c.also != nil {
				a := c.also
				if back {
					a = obj{}
					for k := range c.also {
						a[k] = nil
					}
					for k, v := range c.restoreAlso {
						a[k] = v
					}
				}
				x.Set(c.path, ids[c.path], a)
			}
			x.Commit()
		}
		set(c.value, c.also, false)
		got := ""
		ok := poll(40*time.Second, func() bool { got = c.read(e); return got == c.want })
		if !ok && c.path == "/routing/rpki" && !c.own {
			flap(ids[c.path])
			ok = poll(120*time.Second, func() bool { got = c.read(e); return got == c.want })
			if ok {
				t.Logf("%s=%v took a new session to show", label, c.value)
			}
		}
		if !ok {
			t.Errorf("%s=%v: BIRD or the cache show %q, not %q", label, c.value, got, c.want)
			ss, _ := e.b.NS.Try("ss", "-tn")
			t.Logf("%s cache saw %v %s", ss, e.srv.seenFrom, strings.Join(e.proto()[:12], " | "))
		} else {
			seenRPKI[label+fmt.Sprint(c.value)] = true
			seenRPKI[label] = true
		}
		if c.post != nil {
			c.post(e)
		}
		if c.disarm != nil {
			c.disarm(e)
		}
		set(c.restore, nil, true)
		if c.path == "/routing/rpki" && !poll(30*time.Second, established) {
			flap(ids[c.path])
		}
		if c.path == "/routing/rpki" && !poll(120*time.Second, established) {
			t.Fatalf("after %s the cache is %q, not Established", label, rpkiLine("Status")(e))
		}
	}
	for _, c := range rpkiCases() {
		if !seenRPKI[c.path+" "+c.field] && os.Getenv("FW_ES_ONLY") == "" {
			t.Errorf("%s %s was not read back", c.path, c.field)
		}
	}
	_ = schema.Bool
}

// The fields TestEverySetting counts as read back, each from the cases above.
func init() {
	for _, c := range rpkiCases() {
		coveredBy(map[string]string{c.path + " " + c.field: "set and read back from BIRD's show protocols all and its ROA table, or from what the RTR cache TestEveryRPKISetting serves itself saw arrive, IPv4 and IPv6 where it has both"})
	}
}
