// Package dnstest is an authoritative DNS server for tests, on a loopback UDP port: it checks each
// update's TSIG with its own key, applies A, AAAA and TXT changes to one zone in memory, signs its
// replies, and answers queries from what it holds. It's written from RFC 2136 and RFC 8945 apart
// from the client in dnsupdate, so a test against it fails when the client's wire format or
// signature is wrong, rather than agreeing with itself.
package dnstest

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

var algs = map[string]func() hash.Hash{
	"hmac-sha1": sha1.New, "hmac-sha224": sha256.New224, "hmac-sha256": sha256.New, "hmac-sha384": sha512.New384, "hmac-sha512": sha512.New,
}

// Record is one record the zone holds.
type Record struct {
	Name string
	Type int // 1 A, 16 TXT, 28 AAAA
	TTL  int
	Data []byte
}

// Server is the test server.
type Server struct {
	Zone    string
	KeyName string
	Secret  []byte
	Now     func() time.Time

	// mu guards everything below: the server answers on its own goroutine while a test sets and
	// reads these, so they are reached through the methods, which hold it.
	mu      sync.Mutex
	records []Record
	// rcode, when set, is answered to the next update, signed, instead of applying it.
	rcode int
	// updates counts the updates that verified, refused those that didn't.
	updates, refused int
	// badReplyMAC signs replies with a wrong MAC, as a forged reply would have.
	badReplyMAC bool
	// spoof sends a forged reply (a wrong MAC) with the request's ID before each real reply.
	spoof bool
	// from is the source address of the last update.
	from netip.Addr
	conn *net.UDPConn
}

// SetRcode makes the next update's answer this rcode, signed, instead of applying it.
func (s *Server) SetRcode(rc int) { s.mu.Lock(); s.rcode = rc; s.mu.Unlock() }

// SetBadReplyMAC makes replies carry a wrong MAC, as a forged reply would.
func (s *Server) SetBadReplyMAC(on bool) { s.mu.Lock(); s.badReplyMAC = on; s.mu.Unlock() }

// SetSpoof makes the server send a forged reply, with the request's ID and a MAC that doesn't
// verify, just before each real reply, as an off-path sender that guessed the ID would.
func (s *Server) SetSpoof(on bool) { s.mu.Lock(); s.spoof = on; s.mu.Unlock() }

// UpdateCount is how many updates verified and were applied.
func (s *Server) UpdateCount() int { s.mu.Lock(); defer s.mu.Unlock(); return s.updates }

// RefusedCount is how many updates did not verify.
func (s *Server) RefusedCount() int { s.mu.Lock(); defer s.mu.Unlock(); return s.refused }

// LastFrom is the source address of the last applied update.
func (s *Server) LastFrom() netip.Addr { s.mu.Lock(); defer s.mu.Unlock(); return s.from }

// Start listens on 127.0.0.1 or ::1 on a free port.
func Start(network string, zone, keyName string, secret []byte) (*Server, error) {
	host := "127.0.0.1"
	if network == "udp6" {
		host = "::1"
	}
	c, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(host)})
	if err != nil {
		return nil, err
	}
	s := &Server{Zone: canon(zone), KeyName: canon(keyName), Secret: secret, conn: c, Now: time.Now}
	go s.serve()
	return s, nil
}

// Addr is where it listens.
func (s *Server) Addr() netip.AddrPort { return s.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

// Close stops it.
func (s *Server) Close() { s.conn.Close() }

// Addrs lists the A and AAAA addresses at a name, sorted.
func (s *Server) Addrs(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.records {
		if r.Name == canon(name) && (r.Type == 1 || r.Type == 28) {
			a, _ := netip.AddrFromSlice(r.Data)
			out = append(out, a.String())
		}
	}
	sort.Strings(out)
	return out
}

// TTL is the TTL of the first record of a type at a name, or -1.
func (s *Server) TTL(name string, typ int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.Name == canon(name) && r.Type == typ {
			return r.TTL
		}
	}
	return -1
}

// Put adds a record directly, as what the zone held before a test.
func (s *Server) Put(r Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Name = canon(r.Name)
	s.records = append(s.records, r)
}

// count adds one to a counter under the lock.
func (s *Server) count(n *int) { s.mu.Lock(); *n++; s.mu.Unlock() }

func canon(n string) string { return strings.TrimSuffix(strings.ToLower(n), ".") }

func (s *Server) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		req := append([]byte{}, buf[:n]...)
		reply := s.handle(req, from.Addr())
		if reply == nil {
			continue
		}
		s.mu.Lock()
		spoof := s.spoof
		s.mu.Unlock()
		if spoof && len(req) >= 12 {
			// The real reply with one bit of its MAC flipped: the request's ID and question, a
			// signature that doesn't verify, as an off-path sender that guessed the ID would send.
			fake := append([]byte{}, reply...)
			fake[len(fake)-7] ^= 1
			s.conn.WriteToUDPAddrPort(fake, from)
		}
		s.conn.WriteToUDPAddrPort(reply, from)
	}
}

type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) name() string {
	var labels []string
	for {
		if r.off >= len(r.b) {
			r.err = errors.New("short")
			return ""
		}
		l := int(r.b[r.off])
		r.off++
		if l == 0 {
			return strings.ToLower(strings.Join(labels, "."))
		}
		if l&0xc0 != 0 || r.off+l > len(r.b) {
			r.err = errors.New("compressed or short name")
			return ""
		}
		labels = append(labels, string(r.b[r.off:r.off+l]))
		r.off += l
	}
}

func (r *reader) u16() int {
	if r.off+2 > len(r.b) {
		r.err = errors.New("short")
		return 0
	}
	v := int(binary.BigEndian.Uint16(r.b[r.off:]))
	r.off += 2
	return v
}

func (r *reader) u32() int {
	hi, lo := r.u16(), r.u16()
	return hi<<16 | lo
}

func (r *reader) bytes(n int) []byte {
	if r.off+n > len(r.b) {
		r.err = errors.New("short")
		return nil
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v
}

func wname(n string) []byte {
	var out []byte
	if n = canon(n); n != "" {
		for _, l := range strings.Split(n, ".") {
			out = append(out, byte(len(l)))
			out = append(out, l...)
		}
	}
	return append(out, 0)
}

func p16(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
func p32(b []byte, v int) []byte { return binary.BigEndian.AppendUint32(b, uint32(v)) }

type rr struct {
	name              string
	typ, class, ttl   int
	data              []byte
	start, rdataStart int
}

func (s *Server) handle(msg []byte, from netip.Addr) []byte {
	if len(msg) < 12 {
		return nil
	}
	r := &reader{b: msg, off: 12}
	counts := []int{int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:])), int(binary.BigEndian.Uint16(msg[8:])), int(binary.BigEndian.Uint16(msg[10:]))}
	opcode := int(msg[2]>>3) & 0x0f
	qname := r.name()
	qtype, _ := r.u16(), r.u16()
	if r.err != nil {
		return nil
	}
	if opcode == 0 {
		return s.answer(msg, qname, qtype)
	}
	if opcode != 5 {
		return nil
	}
	var recs []rr
	for i := 0; i < counts[1]+counts[2]+counts[3]; i++ {
		x := rr{start: r.off}
		x.name = r.name()
		x.typ, x.class, x.ttl = r.u16(), r.u16(), r.u32()
		l := r.u16()
		x.rdataStart = r.off
		x.data = r.bytes(l)
		if r.err != nil {
			return nil
		}
		recs = append(recs, x)
	}
	if len(recs) == 0 || recs[len(recs)-1].typ != 250 {
		return s.reply(msg, qname, 9, nil) // NOTAUTH, unsigned
	}
	t := recs[len(recs)-1]
	tr := &reader{b: t.data}
	alg := tr.name()
	timeRaw := tr.bytes(6)
	fudge := tr.u16()
	mac := tr.bytes(tr.u16())
	tr.u16() // original id
	tr.u16()
	tr.bytes(tr.u16())
	if tr.err != nil {
		return nil
	}
	h, ok := algs[alg]
	if !ok || t.name != s.KeyName {
		s.count(&s.refused)
		return s.reply(msg, qname, 9, &tsigOut{alg: alg, err: 17, timeRaw: timeRaw, fudge: fudge}) // BADKEY
	}
	body := append([]byte{}, msg[:t.start]...)
	binary.BigEndian.PutUint16(body[10:], uint16(counts[3]-1))
	m := hmac.New(h, s.Secret)
	m.Write(body)
	m.Write(wname(t.name))
	m.Write(p32(p16(nil, 255), 0))
	m.Write(wname(alg))
	m.Write(timeRaw)
	m.Write(p16(p16(p16(nil, fudge), 0), 0))
	if !hmac.Equal(m.Sum(nil), mac) {
		s.count(&s.refused)
		return s.reply(msg, qname, 9, &tsigOut{alg: alg, err: 16, timeRaw: timeRaw, fudge: fudge}) // BADSIG
	}
	signed := int64(binary.BigEndian.Uint16(timeRaw))<<32 | int64(binary.BigEndian.Uint32(timeRaw[2:]))
	if d := s.Now().Unix() - signed; d > int64(fudge) || d < -int64(fudge) {
		s.count(&s.refused)
		return s.reply(msg, qname, 9, &tsigOut{alg: alg, err: 18, timeRaw: timeRaw, fudge: fudge, reqMAC: mac}) // BADTIME
	}
	s.mu.Lock()
	rcode, badMAC := s.rcode, s.badReplyMAC
	s.rcode = 0
	if rcode == 0 {
		if canon(qname) != s.Zone {
			rcode = 10 // NOTZONE
		}
		for _, x := range recs[:len(recs)-1] {
			if x.name != s.Zone && !strings.HasSuffix(x.name, "."+s.Zone) {
				rcode = 10
			}
		}
	}
	if rcode == 0 {
		s.updates++
		s.from = from
		for _, x := range recs[counts[1] : len(recs)-1] {
			s.apply(x)
		}
	}
	s.mu.Unlock()
	return s.reply(msg, qname, rcode, &tsigOut{alg: alg, timeRaw: timeRaw, fudge: fudge, reqMAC: mac, badMACOut: badMAC})
}

// apply is one update-section record (RFC 2136 3.4.2).
func (s *Server) apply(x rr) {
	keep := s.records[:0:0]
	switch x.class {
	case 255: // delete an RRset, or every set at the name
		for _, r := range s.records {
			if !(r.Name == x.name && (x.typ == 255 || r.Type == x.typ)) {
				keep = append(keep, r)
			}
		}
		s.records = keep
	case 254: // delete one record
		for _, r := range s.records {
			if !(r.Name == x.name && r.Type == x.typ && string(r.Data) == string(x.data)) {
				keep = append(keep, r)
			}
		}
		s.records = keep
	case 1:
		for i, r := range s.records {
			if r.Name == x.name && r.Type == x.typ && string(r.Data) == string(x.data) {
				s.records[i].TTL = x.ttl
				return
			}
		}
		s.records = append(s.records, Record{Name: x.name, Type: x.typ, TTL: x.ttl, Data: append([]byte{}, x.data...)})
	}
}

type tsigOut struct {
	alg       string
	err       int
	timeRaw   []byte
	fudge     int
	reqMAC    []byte
	badMACOut bool
}

// reply answers with a header, the question or zone, and answers, signed when t is set and the
// request verified (err 0 or BADTIME), and otherwise with an empty MAC, as RFC 8945 5.3.2 has it.
func (s *Server) reply(req []byte, qname string, rcode int, t *tsigOut) []byte {
	return s.build(req, qname, rcode, nil, t)
}

func (s *Server) build(req []byte, qname string, rcode int, answers []Record, t *tsigOut) []byte {
	out := append([]byte{}, req[0], req[1])
	out = append(out, 0x80|req[2]&0x78, byte(rcode))
	qtype := 6
	if int(req[2]>>3)&0x0f == 0 {
		qr := &reader{b: req, off: 12}
		qr.name()
		qtype = qr.u16()
	}
	out = p16(out, 1)
	out = p16(out, len(answers))
	out = p16(out, 0)
	out = p16(out, 0)
	out = append(out, wname(qname)...)
	out = p16(p16(out, qtype), 1)
	for _, a := range answers {
		out = append(out, wname(a.Name)...)
		out = p16(p16(out, a.Type), 1)
		out = p32(out, a.TTL)
		out = p16(out, len(a.Data))
		out = append(out, a.Data...)
	}
	if t == nil {
		return out
	}
	var mac []byte
	if t.err == 0 || t.err == 18 {
		m := hmac.New(algs[t.alg], s.Secret)
		m.Write(p16(nil, len(t.reqMAC)))
		m.Write(t.reqMAC)
		m.Write(out)
		m.Write(wname(s.KeyName))
		m.Write(p32(p16(nil, 255), 0))
		m.Write(wname(t.alg))
		m.Write(t.timeRaw)
		m.Write(p16(p16(p16(nil, t.fudge), t.err), 0))
		mac = m.Sum(nil)
		if t.badMACOut {
			mac[0] ^= 1
		}
	}
	binary.BigEndian.PutUint16(out[10:], 1)
	rd := append(wname(t.alg), t.timeRaw...)
	rd = p16(rd, t.fudge)
	rd = p16(rd, len(mac))
	rd = append(rd, mac...)
	rd = append(rd, req[0], req[1])
	rd = p16(rd, t.err)
	rd = p16(rd, 0)
	out = append(out, wname(s.KeyName)...)
	out = p16(p16(out, 250), 255)
	out = p32(out, 0)
	out = p16(out, len(rd))
	return append(out, rd...)
}

func (s *Server) answer(req []byte, qname string, qtype int) []byte {
	s.mu.Lock()
	var ans []Record
	for _, r := range s.records {
		if r.Name == canon(qname) && r.Type == qtype {
			ans = append(ans, r)
		}
	}
	s.mu.Unlock()
	return s.build(req, qname, 0, ans, nil)
}
