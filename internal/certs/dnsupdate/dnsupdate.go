// Package dnsupdate sends RFC 2136 dynamic updates signed with TSIG (RFC 8945), for ACME's dns-01
// challenge: a TXT record added at _acme-challenge.<name> and taken away again, and for the dynamic
// DNS addon: a name's A and AAAA sets replaced whole. Most authoritative servers take these, so one
// way covers many DNS hosts, and other hosts' APIs are addons (A-312, A-337). Only what those need
// is here: TXT, A and AAAA records, one zone, a signed request and a checked reply.
package dnsupdate

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Algorithms are the TSIG algorithms by the schema's names, with their names on the wire.
var Algorithms = map[string]struct {
	Wire string
	Hash func() hash.Hash
}{
	"hmac-sha1":   {"hmac-sha1.", sha1.New},
	"hmac-sha224": {"hmac-sha224.", sha256.New224},
	"hmac-sha256": {"hmac-sha256.", sha256.New},
	"hmac-sha384": {"hmac-sha384.", sha512.New384},
	"hmac-sha512": {"hmac-sha512.", sha512.New},
}

// Server is where updates go, and how they're signed.
type Server struct {
	Addr      netip.AddrPort
	Zone      string
	KeyName   string
	Algorithm string
	Secret    []byte
	TCP       bool
	Timeout   time.Duration
	// Local, when set, is the address updates leave from, so they go out the interface whose
	// address they publish (the dynamic DNS addon's "which way the update leaves").
	Local netip.Addr
	// Now is the clock TSIG's time comes from. Tests replace it.
	Now func() time.Time
}

const (
	typeA    = 1
	typeSOA  = 6
	typeTXT  = 16
	typeAAAA = 28
	typeTSIG = 250
	classIN  = 1
	classANY = 255
	classNON = 254
	fudge    = 300
)

// Rcodes the server can answer with, in words.
var rcodes = map[int]string{1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET",
	8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 16: "BADSIG", 17: "BADKEY", 18: "BADTIME"}

// Error is a refusal from the server, with its rcode and any TSIG error.
type Error struct {
	Rcode, TSIGError int
}

func (e *Error) Error() string {
	s := fmt.Sprintf("the DNS server refused the update: %s", rcodeName(e.Rcode))
	if e.TSIGError != 0 {
		s += ", TSIG " + rcodeName(e.TSIGError)
	}
	return s
}

func rcodeName(n int) string {
	if s, ok := rcodes[n]; ok {
		return s
	}
	return fmt.Sprintf("rcode %d", n)
}

// name writes a domain name, uncompressed and in lower case.
func name(s string) ([]byte, error) {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	var out []byte
	if s != "" {
		for _, l := range strings.Split(s, ".") {
			if l == "" || len(l) > 63 {
				return nil, fmt.Errorf("%q isn't a domain name", s)
			}
			out = append(out, byte(len(l)))
			out = append(out, l...)
		}
	}
	return append(out, 0), nil
}

func u16(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
func u32(b []byte, v int) []byte { return binary.BigEndian.AppendUint32(b, uint32(v)) }

func txtData(value string) ([]byte, error) {
	if len(value) > 255 {
		return nil, errors.New("a TXT string longer than 255 bytes")
	}
	return append([]byte{byte(len(value))}, value...), nil
}

// Within says whether a name is the zone or under it.
func Within(n, zone string) bool {
	n = strings.TrimSuffix(strings.ToLower(n), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	return n == zone || strings.HasSuffix(n, "."+zone)
}

// update builds one update message: the zone, and the records, each as class, ttl and rdata.
func (s Server) update(id uint16, rrName string, recs []rr) ([]byte, error) {
	if !Within(rrName, s.Zone) {
		return nil, fmt.Errorf("%s isn't in zone %s", rrName, s.Zone)
	}
	zn, err := name(s.Zone)
	if err != nil {
		return nil, err
	}
	nn, err := name(rrName)
	if err != nil {
		return nil, err
	}
	msg := u16(nil, int(id))
	msg = u16(msg, 5<<11) // opcode UPDATE
	msg = u16(msg, 1)     // ZOCOUNT
	msg = u16(msg, 0)     // PRCOUNT
	msg = u16(msg, len(recs))
	msg = u16(msg, 0) // ADCOUNT, until TSIG
	msg = append(msg, zn...)
	msg = u16(msg, typeSOA)
	msg = u16(msg, classIN)
	for _, r := range recs {
		msg = append(msg, nn...)
		msg = u16(msg, r.typ)
		msg = u16(msg, r.class)
		msg = u32(msg, r.ttl)
		msg = u16(msg, len(r.data))
		msg = append(msg, r.data...)
	}
	return msg, nil
}

type rr struct {
	typ, class, ttl int
	data            []byte
}

// sign adds a TSIG record to a message, and returns the MAC, which the reply's is computed over.
func (s Server) sign(msg []byte, now time.Time) ([]byte, []byte, error) {
	alg, ok := Algorithms[s.Algorithm]
	if !ok {
		return nil, nil, fmt.Errorf("no TSIG algorithm %s", s.Algorithm)
	}
	kn, err := name(s.KeyName)
	if err != nil {
		return nil, nil, err
	}
	an, _ := name(alg.Wire)
	signed := now.Unix()
	vars := append([]byte{}, kn...)
	vars = u16(vars, classANY)
	vars = u32(vars, 0)
	vars = append(vars, an...)
	vars = append(vars, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	vars = u16(vars, fudge)
	vars = u16(vars, 0) // error
	vars = u16(vars, 0) // other len
	m := hmac.New(alg.Hash, s.Secret)
	m.Write(msg)
	m.Write(vars)
	mac := m.Sum(nil)
	rd := append([]byte{}, an...)
	rd = append(rd, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	rd = u16(rd, fudge)
	rd = u16(rd, len(mac))
	rd = append(rd, mac...)
	rd = append(rd, msg[0], msg[1]) // original id
	rd = u16(rd, 0)
	rd = u16(rd, 0)
	out := append([]byte{}, msg...)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	out = append(out, kn...)
	out = u16(out, typeTSIG)
	out = u16(out, classANY)
	out = u32(out, 0)
	out = u16(out, len(rd))
	out = append(out, rd...)
	return out, mac, nil
}

// exchange sends a message and reads the reply, over UDP with TCP when the reply is cut short,
// or over TCP alone. Over UDP a datagram is taken only if accept says so (nil takes any with the
// request's ID): one that has the ID but fails accept is noise or a forgery, and is skipped while
// the real reply is waited for, so a sender that guessed the 16-bit ID can't abort the exchange
// If no acceptable reply comes, the error says the last one skipped.
func (s Server) exchange(ctx context.Context, msg []byte, accept func(reply []byte) error) ([]byte, error) {
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	if !s.TCP {
		if s.Local.IsValid() {
			d.LocalAddr = &net.UDPAddr{IP: s.Local.AsSlice()}
		}
		c, err := d.DialContext(ctx, "udp", s.Addr.String())
		if err != nil {
			return nil, err
		}
		defer c.Close()
		if dl, ok := ctx.Deadline(); ok {
			c.SetDeadline(dl)
		}
		if _, err := c.Write(msg); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		var skipped error
	udp:
		for {
			n, err := c.Read(buf)
			if err != nil {
				if skipped != nil {
					return nil, fmt.Errorf("%w (a reply that was skipped: %v)", err, skipped)
				}
				return nil, err
			}
			if n >= 12 && buf[0] == msg[0] && buf[1] == msg[1] {
				if buf[2]&0x02 != 0 {
					break udp // truncated: again over TCP, where the reply is checked in full
				}
				if accept != nil {
					if err := accept(buf[:n]); err != nil {
						skipped = err
						continue
					}
				}
				return buf[:n], nil
			}
		}
	}
	d.LocalAddr = nil
	if s.Local.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: s.Local.AsSlice()}
	}
	c, err := d.DialContext(ctx, "tcp", s.Addr.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if _, err := c.Write(append(u16(nil, len(msg)), msg...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func newID() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func (s Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s Server) send(ctx context.Context, rrName string, recs []rr) error {
	if !s.Addr.IsValid() {
		return errors.New("no DNS server to send the update to")
	}
	msg, err := s.update(newID(), rrName, recs)
	if err != nil {
		return err
	}
	signed, mac, err := s.sign(msg, s.now())
	if err != nil {
		return err
	}
	reply, err := s.exchange(ctx, signed, func(reply []byte) error {
		// A reply the server could not sign has no TSIG to verify and is a real answer (a refusal,
		// say), so it passes; one that claims a good answer or a signature must verify.
		if err := s.check(reply, msg, mac); err != nil {
			var e *Error
			if errors.As(err, &e) {
				return nil
			}
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("the DNS server at %s didn't answer: %w", s.Addr, err)
	}
	return s.check(reply, msg, mac)
}

// check reads a reply: its rcode, and its TSIG, which must be there and verify with the key over
// the request's MAC, unless the server says it couldn't verify the request, when it can't sign.
func (s Server) check(reply, req, reqMAC []byte) error {
	if len(reply) < 12 || reply[0] != req[0] || reply[1] != req[1] || reply[2]&0x80 == 0 {
		return errors.New("not a reply to the update")
	}
	rcode := int(reply[3] & 0x0f)
	t, err := findTSIG(reply)
	if err != nil {
		if rcode != 0 {
			return &Error{Rcode: rcode}
		}
		return fmt.Errorf("the reply isn't signed: %w", err)
	}
	if t.err != 0 {
		return &Error{Rcode: rcode, TSIGError: t.err}
	}
	alg := Algorithms[s.Algorithm]
	m := hmac.New(alg.Hash, s.Secret)
	m.Write(u16(nil, len(reqMAC)))
	m.Write(reqMAC)
	body := append([]byte{}, reply[:t.start]...)
	binary.BigEndian.PutUint16(body[10:], binary.BigEndian.Uint16(body[10:])-1)
	binary.BigEndian.PutUint16(body[0:], uint16(t.origID))
	m.Write(body)
	kn, _ := name(s.KeyName)
	an, _ := name(alg.Wire)
	vars := append([]byte{}, kn...)
	vars = u16(vars, classANY)
	vars = u32(vars, 0)
	vars = append(vars, an...)
	vars = append(vars, t.timeRaw...)
	vars = u16(vars, t.fudge)
	vars = u16(vars, t.err)
	vars = u16(vars, len(t.other))
	vars = append(vars, t.other...)
	m.Write(vars)
	if !hmac.Equal(m.Sum(nil), t.mac) {
		return errors.New("the reply's TSIG doesn't verify with the key")
	}
	if rcode != 0 {
		return &Error{Rcode: rcode}
	}
	return nil
}

type tsigRR struct {
	start   int
	timeRaw []byte
	fudge   int
	mac     []byte
	origID  int
	err     int
	other   []byte
}

// skipName moves past a name, which in a reply may be compressed.
func skipName(b []byte, off int) (int, error) {
	for {
		if off >= len(b) {
			return 0, errors.New("a name runs off the end")
		}
		l := int(b[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			return off + 2, nil
		default:
			off += 1 + l
		}
	}
}

// findTSIG finds the reply's TSIG, which has to be its last record.
func findTSIG(b []byte) (tsigRR, error) {
	counts := []int{int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:])), int(binary.BigEndian.Uint16(b[8:])), int(binary.BigEndian.Uint16(b[10:]))}
	if counts[3] == 0 {
		return tsigRR{}, errors.New("no TSIG record")
	}
	off := 12
	var err error
	for i := 0; i < counts[0]; i++ {
		if off, err = skipName(b, off); err != nil {
			return tsigRR{}, err
		}
		off += 4
	}
	total := counts[1] + counts[2] + counts[3]
	for i := 0; i < total; i++ {
		start := off
		if off, err = skipName(b, off); err != nil {
			return tsigRR{}, err
		}
		if off+10 > len(b) {
			return tsigRR{}, errors.New("a record runs off the end")
		}
		typ := int(binary.BigEndian.Uint16(b[off:]))
		rdlen := int(binary.BigEndian.Uint16(b[off+8:]))
		rd := off + 10
		if rd+rdlen > len(b) {
			return tsigRR{}, errors.New("a record runs off the end")
		}
		if i == total-1 && typ == typeTSIG {
			p, err := skipName(b, rd)
			if err != nil || p+10 > rd+rdlen {
				return tsigRR{}, errors.New("a TSIG record that can't be read")
			}
			t := tsigRR{start: start, timeRaw: append([]byte{}, b[p:p+6]...), fudge: int(binary.BigEndian.Uint16(b[p+6:]))}
			ml := int(binary.BigEndian.Uint16(b[p+8:]))
			p += 10
			if p+ml+6 > rd+rdlen {
				return tsigRR{}, errors.New("a TSIG record that can't be read")
			}
			t.mac = b[p : p+ml]
			p += ml
			t.origID = int(binary.BigEndian.Uint16(b[p:]))
			t.err = int(binary.BigEndian.Uint16(b[p+2:]))
			ol := int(binary.BigEndian.Uint16(b[p+4:]))
			p += 6
			if p+ol > rd+rdlen {
				return tsigRR{}, errors.New("a TSIG record that can't be read")
			}
			t.other = b[p : p+ol]
			return t, nil
		}
		off = rd + rdlen
	}
	return tsigRR{}, errors.New("no TSIG record")
}

// AddTXT adds one TXT record, beside any already there.
func (s Server) AddTXT(ctx context.Context, rrName, value string, ttl int) error {
	d, err := txtData(value)
	if err != nil {
		return err
	}
	return s.send(ctx, rrName, []rr{{typ: typeTXT, class: classIN, ttl: ttl, data: d}})
}

// DeleteTXT removes that one record, and leaves any others at the name.
func (s Server) DeleteTXT(ctx context.Context, rrName, value string) error {
	d, err := txtData(value)
	if err != nil {
		return err
	}
	return s.send(ctx, rrName, []rr{{typ: typeTXT, class: classNON, ttl: 0, data: d}})
}

// AddrSet is a name's whole A set (IPv6 false) or AAAA set (IPv6 true). No addresses deletes it.
type AddrSet struct {
	IPv6  bool
	Addrs []netip.Addr
}

// SetAddrs replaces each set in one update, so the name never holds half of a change: each set is
// deleted and its addresses added in the same message, which the server applies whole or not at
// all (RFC 2136 3.4). A set not named is left as it is.
func (s Server) SetAddrs(ctx context.Context, rrName string, ttl int, sets ...AddrSet) error {
	if len(sets) == 0 {
		return errors.New("no address set to update")
	}
	var recs []rr
	for _, set := range sets {
		typ, kind := typeA, "an A"
		if set.IPv6 {
			typ, kind = typeAAAA, "an AAAA"
		}
		recs = append(recs, rr{typ: typ, class: classANY})
		for _, a := range set.Addrs {
			if a.Is6() != set.IPv6 || a.Is4In6() || !a.IsValid() {
				return fmt.Errorf("%s isn't an address for %s record", a, kind)
			}
			recs = append(recs, rr{typ: typ, class: classIN, ttl: ttl, data: a.AsSlice()})
		}
	}
	return s.send(ctx, rrName, recs)
}

// LookupAddrs asks the server, unsigned and with no recursion wanted, for a name's A and AAAA
// records: what it answers for the name now.
func (s Server) LookupAddrs(ctx context.Context, rrName string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, typ := range []int{typeA, typeAAAA} {
		rds, err := s.lookup(ctx, rrName, typ)
		if err != nil {
			return nil, err
		}
		for _, rd := range rds {
			if a, ok := netip.AddrFromSlice(rd); ok && (len(rd) == 4) == (typ == typeA) {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// LookupTXT asks the server, unsigned, for a name's TXT strings, to see an update has taken.
func (s Server) LookupTXT(ctx context.Context, rrName string) ([]string, error) {
	rds, err := s.lookup(ctx, rrName, typeTXT)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rd := range rds {
		var sb strings.Builder
		for p := 0; p < len(rd); {
			l := int(rd[p])
			if p+1+l > len(rd) {
				break
			}
			sb.Write(rd[p+1 : p+1+l])
			p += 1 + l
		}
		out = append(out, sb.String())
	}
	return out, nil
}

// lookup asks for one type at a name and returns the answers' rdata.
func (s Server) lookup(ctx context.Context, rrName string, typ int) ([][]byte, error) {
	nn, err := name(rrName)
	if err != nil {
		return nil, err
	}
	id := newID()
	msg := u16(nil, int(id))
	msg = u16(msg, 0) // a query, with no recursion wanted
	msg = u16(msg, 1)
	msg = u16(msg, 0)
	msg = u16(msg, 0)
	msg = u16(msg, 0)
	msg = append(msg, nn...)
	msg = u16(msg, typ)
	msg = u16(msg, classIN)
	reply, err := s.exchange(ctx, msg, nil)
	if err != nil {
		return nil, err
	}
	if len(reply) < 12 || reply[0] != msg[0] || reply[1] != msg[1] {
		return nil, errors.New("not a reply to the query")
	}
	if rc := int(reply[3] & 0x0f); rc != 0 && rc != 3 {
		return nil, &Error{Rcode: rc}
	}
	off, err := skipName(reply, 12)
	if err != nil {
		return nil, err
	}
	off += 4
	var out [][]byte
	for i := 0; i < int(binary.BigEndian.Uint16(reply[6:])); i++ {
		if off, err = skipName(reply, off); err != nil || off+10 > len(reply) {
			return nil, errors.New("an answer that can't be read")
		}
		t := int(binary.BigEndian.Uint16(reply[off:]))
		rdlen := int(binary.BigEndian.Uint16(reply[off+8:]))
		rd := off + 10
		if rd+rdlen > len(reply) {
			return nil, errors.New("an answer that can't be read")
		}
		if t == typ {
			out = append(out, append([]byte{}, reply[rd:rd+rdlen]...))
		}
		off = rd + rdlen
	}
	return out, nil
}
