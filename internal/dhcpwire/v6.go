package dhcpwire

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// DHCPv6 message types.
const (
	Solicit6     = 1
	Advertise6   = 2
	Request6     = 3
	Confirm6     = 4
	Renew6       = 5
	Rebind6      = 6
	Reply6       = 7
	Release6     = 8
	Decline6     = 9
	Reconfigure6 = 10
	InfoReq6     = 11
	RelayForw6   = 12
	RelayRepl6   = 13
)

// DHCPv6 options the relay uses.
const (
	OptIANA        = 3
	OptIAAddr      = 5
	OptRelayMsg    = 9
	OptInterfaceID = 18
	OptIAPD        = 25
	OptIAPrefix    = 26
	OptRemoteID    = 37
	OptSubscriber  = 38
	OptClientLL    = 79
	OptStatus      = 13
)

// Opt6 is one DHCPv6 option.
type Opt6 struct {
	Code uint16
	Data []byte
}

// ParseOpts6 reads a run of options.
func ParseOpts6(b []byte) ([]Opt6, error) {
	var out []Opt6
	for i := 0; i < len(b); {
		if i+4 > len(b) {
			return nil, errors.New("an option header runs past the end")
		}
		code, l := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		if i+4+l > len(b) {
			return nil, errors.New("an option runs past the end")
		}
		out = append(out, Opt6{Code: code, Data: append([]byte(nil), b[i+4:i+4+l]...)})
		i += 4 + l
	}
	return out, nil
}

// MarshalOpts6 writes a run of options.
func MarshalOpts6(opts []Opt6) []byte {
	var b []byte
	for _, o := range opts {
		b = binary.BigEndian.AppendUint16(b, o.Code)
		b = binary.BigEndian.AppendUint16(b, uint16(len(o.Data)))
		b = append(b, o.Data...)
	}
	return b
}

// Relay6 is a Relay-Forward or Relay-Reply message.
type Relay6 struct {
	Type     byte
	Hops     byte
	LinkAddr netip.Addr
	PeerAddr netip.Addr
	Options  []Opt6
}

// ParseRelay6 reads a relay message.
func ParseRelay6(b []byte) (*Relay6, error) {
	if len(b) < 34 {
		return nil, errors.New("too short to be a relay message")
	}
	r := &Relay6{Type: b[0], Hops: b[1], LinkAddr: netip.AddrFrom16([16]byte(b[2:18])), PeerAddr: netip.AddrFrom16([16]byte(b[18:34]))}
	var err error
	r.Options, err = ParseOpts6(b[34:])
	return r, err
}

// Marshal writes a relay message.
func (r *Relay6) Marshal() []byte {
	b := []byte{r.Type, r.Hops}
	la, pa := r.LinkAddr.As16(), r.PeerAddr.As16()
	b = append(b, la[:]...)
	b = append(b, pa[:]...)
	return append(b, MarshalOpts6(r.Options)...)
}

// Get returns an option.
func (r *Relay6) Get(code uint16) ([]byte, bool) {
	for _, o := range r.Options {
		if o.Code == code {
			return o.Data, true
		}
	}
	return nil, false
}

// Delegations finds the prefixes a Reply delegates, each with its valid lifetime, from its IA_PDs.
func Delegations(msg []byte) []Delegated {
	if len(msg) < 4 || msg[0] != Reply6 {
		return nil
	}
	opts, err := ParseOpts6(msg[4:])
	if err != nil {
		return nil
	}
	var out []Delegated
	for _, o := range opts {
		if o.Code != OptIAPD || len(o.Data) < 12 {
			continue
		}
		sub, err := ParseOpts6(o.Data[12:])
		if err != nil {
			continue
		}
		for _, s := range sub {
			if s.Code != OptIAPrefix || len(s.Data) < 25 {
				continue
			}
			valid := binary.BigEndian.Uint32(s.Data[4:8])
			// A length over 128 gives an invalid prefix, which Masked keeps invalid: a caller has
			// to refuse it, as it isn't a prefix at all.
			p := netip.PrefixFrom(netip.AddrFrom16([16]byte(s.Data[9:25])), int(s.Data[8]))
			out = append(out, Delegated{Prefix: p.Masked(), Len: int(s.Data[8]), Valid: valid})
		}
	}
	return out
}

// Delegated is a prefix a server delegated, as a reply says.
type Delegated struct {
	Prefix netip.Prefix
	// Len is the prefix length as sent, which Prefix can't hold when it's over 128.
	Len   int
	Valid uint32
}
