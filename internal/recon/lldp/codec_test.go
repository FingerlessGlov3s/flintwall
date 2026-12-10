package lldp

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// hexFrame builds a frame from hex written out by hand from IEEE 802.1AB's TLV layout, with spaces
// allowed. The encoder is not used, so the decoder is checked against the standard and not against itself.
func hexFrame(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	hdr = "0180c200000e 020000000002 88cc "
	// chassis (mac 02:aa:bb:cc:dd:ee), port "ge1", ttl 120
	mandatory = "0207 04 02aabbccddee  0404 05 676531  0602 0078 "
)

func TestDecodeAHandWrittenFrame(t *testing.T) {
	b := hexFrame(t, hdr+mandatory+
		"0a03 737731 "+ // system name "sw1"
		"0c05 6c6f6e6731 "+ // system description "long1"
		"0e04 0014 0014 "+ // capabilities: bridge + router, both enabled
		"100c 05 01 c0000201 02 00000001 00 "+ // management address 192.0.2.1
		"1018 11 02 20010db8000000000000000000000001 02 00000001 00 "+ // management address 2001:db8::1 (length 24: 1+1+16+1+4+1)
		"fe06 0080c2 01 000a "+ // 802.1 port VLAN ID 10
		"fe09 00120f 01 03 0001 001e "+ // 802.3 MAC/PHY: autoneg supported+enabled, advertised 0x0001, MAU 30
		"fe06 00120f 04 05ee "+ // 802.3 maximum frame size 1518
		"fe05 aabbcc 01 ff "+ // an organisation we do not decode
		"0800 "+ // port description (type 4), empty
		"0000")
	src, f, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if src.String() != "02:00:00:00:00:02" || f.Chassis.Subtype != SubChassisMAC || net.HardwareAddr(f.Chassis.Value).String() != "02:aa:bb:cc:dd:ee" ||
		f.Port.Subtype != SubPortIfName || string(f.Port.Value) != "ge1" || f.TTL != 120 {
		t.Errorf("mandatory: %+v %v", f, src)
	}
	if string(f.SysName) != "sw1" || string(f.SysDesc) != "long1" || !f.HasCaps || f.Caps != 0x14 || f.Enabled != 0x14 {
		t.Errorf("optional: %+v", f)
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	if len(f.Mgmt) != 2 || f.Mgmt[0] != want[0] || f.Mgmt[1] != want[1] {
		t.Errorf("mgmt: %v", f.Mgmt)
	}
	if !f.HasPVID || f.PVID != 10 || f.MaxFrame != 1518 || !strings.Contains(f.MACPHY, "autoneg on") || !strings.Contains(f.MACPHY, "mau 30") {
		t.Errorf("org: %+v", f)
	}
	if f.Unknown != 1 || f.TLVsDiscarded != 0 || len(f.PortDesc) != 0 {
		t.Errorf("unknown %d discarded %d portdesc %v", f.Unknown, f.TLVsDiscarded, f.PortDesc)
	}
}

func TestDecodeRefusals(t *testing.T) {
	good := hdr + mandatory + "0000"
	if _, _, err := Decode(hexFrame(t, good)); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, c := range map[string]struct {
		hex  string
		want error
	}{
		"too short":                   {"0180c200000e", ErrShort},
		"another LLDP group":          {"0180c2000003 020000000002 88cc " + mandatory, ErrNotLLDP},
		"another ethertype":           {"0180c200000e 020000000002 0800 " + mandatory, ErrNotLLDP},
		"port before chassis":         {hdr + "0404 05 676531  0207 04 02aabbccddee  0602 0078 0000", ErrMandatory},
		"no ttl":                      {hdr + "0207 04 02aabbccddee  0404 05 676531 0000", ErrMandatory},
		"only a chassis":              {hdr + "0207 04 02aabbccddee", ErrMandatory},
		"a TLV past the frame":        {hdr + mandatory + "0a10 7377", ErrTLVLength},
		"a TLV one byte past the end": {hdr + mandatory + "0a03 7377", ErrTLVLength},
		"a header cut in two":         {hdr + mandatory + "0a", ErrTLVLength},
		"ttl of three bytes":          {hdr + "0207 04 02aabbccddee  0404 05 676531  0603 000078 0000", ErrBadMandate},
		"a chassis of no bytes":       {hdr + "0200  0404 05 676531  0602 0078 0000", ErrBadMandate},
		"a chassis over 256 bytes":    {hdr + "0301 " + strings.Repeat("04", 257) + " 0404 05 676531 0602 0078 0000", ErrBadMandate},
		"a second ttl":                {hdr + mandatory + "0602 0078 0000", ErrMandatory},
		"the length bits all set":     {hdr + mandatory + "01ff 00", ErrTLVLength},
	} {
		if _, _, err := Decode(hexFrame(t, c.hex)); err != c.want {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// A TLV with a wrong length is dropped and counted, and the frame goes on: the near miss of the above.
	_, f, err := Decode(hexFrame(t, hdr+mandatory+"0e03 000000 "+"0a03 737731 0000"))
	if err != nil || f.TLVsDiscarded != 1 || f.HasCaps || string(f.SysName) != "sw1" {
		t.Errorf("a short capabilities TLV: %v %+v", err, f)
	}
	// Padding after the End TLV, as an Ethernet minimum frame has, is not read.
	_, f, err = Decode(hexFrame(t, good+"ffffffffffffffffffffffff"))
	if err != nil || f.Unknown != 0 {
		t.Errorf("padding: %v %+v", err, f)
	}
	// A frame with no End TLV that stops cleanly after the mandatory ones is accepted; one that stops
	// in the middle of a TLV header is not (above).
	if _, _, err := Decode(hexFrame(t, hdr+mandatory)); err != nil {
		t.Errorf("no End TLV: %v", err)
	}
	// A management address whose lengths lie is not decoded and not an error.
	_, f, err = Decode(hexFrame(t, hdr+mandatory+"1004 09 01 c000 0000"))
	if err != nil || len(f.Mgmt) != 0 || f.Unknown != 1 {
		t.Errorf("bad mgmt: %v %+v", err, f)
	}
}

// Escape sequences, bidirectional overrides and invalid UTF-8 in a neighbour's names are shown as text.
func TestNamesAreEscaped(t *testing.T) {
	b := hexFrame(t, hdr+mandatory+"0a0a 1b5b324a 1b5d303b6f 00 0000")
	_, f, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	got := Escape(string(f.SysName))
	if strings.ContainsAny(got, "\x1b\x00") || !strings.Contains(got, `\x1b`) || !strings.Contains(got, `\x00`) {
		t.Errorf("%q", got)
	}
	for in, want := range map[string]string{"a\u202eb": `a\u202eb`, "ok name": "ok name", "bad\xff": "bad?", "\u009b31m": `\x9b31m`, "tab\there": `tab\x09here`} {
		if got := Escape(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// IDs of every subtype show without trusting them.
	if s := (ID{Subtype: SubPortIfName, Value: []byte("e\x1b0")}).PortString(); strings.ContainsRune(s, 0x1b) {
		t.Errorf("%q", s)
	}
}

// What is sent is read back by hand: the bytes are the standard's.
func TestEncodeMatchesTheStandard(t *testing.T) {
	s := Sent{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, Chassis: net.HardwareAddr{2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}, Port: ID{SubPortIfName, []byte("lan0")},
		TTL: 121, PortDesc: "lan0", SysName: "fw", SysDesc: "Flintwall 1.0", Mgmt: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, IfIndex: 3}
	got := hex.EncodeToString(Encode(s))
	want := strings.Join(strings.Fields("0180c200000e 020000000001 88cc "+
		"0207 04 02aabbccddee  0405 05 6c616e30  0602 0079  0804 6c616e30  0a02 6677  0c0d 466c696e7477616c6c20312e30 "+
		"0e04 0010 0010  100c 05 01 c0000201 02 00000003 00  0000"), "")
	if got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	// A shutdown frame has the three mandatory TLVs with a TTL of 0 and the End, and nothing else.
	s.TTL = 0
	if got := hex.EncodeToString(Encode(s)); got != strings.Join(strings.Fields("0180c200000e 020000000001 88cc 0207 04 02aabbccddee 0405 05 6c616e30 0602 0000 0000"), "") {
		t.Errorf("shutdown: %s", got)
	}
	// A bridge port also says bridge, and an IPv6 address is subtype 2.
	s.TTL, s.Bridge, s.Mgmt = 30, true, []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	_, f, err := Decode(Encode(s))
	if err != nil || f.Caps != 0x14 || len(f.Mgmt) != 1 || f.Mgmt[0] != s.Mgmt[0] || f.TTL != 30 {
		t.Errorf("%v %+v", err, f)
	}
	// A description over 255 bytes is cut, not sent as a TLV the standard forbids.
	s.SysDesc = strings.Repeat("x", 400)
	if _, f, err := Decode(Encode(s)); err != nil || len(f.SysDesc) != 255 {
		t.Errorf("long description: %v %d", err, len(f.SysDesc))
	}
}

// Hostile input: every prefix of a good frame, every single-byte change of it, and random bytes. The
// decoder returns an error or a frame, and never panics or reads outside the slice.
func TestDecodeNeverPanics(t *testing.T) {
	good := hexFrame(t, hdr+mandatory+"0a03 737731 0e04 00140014 100c 0501c00002010200000001 00 fe0600 80c2 01000a 0000")
	for n := 0; n <= len(good); n++ {
		Decode(good[:n])
	}
	for i := range good {
		for _, v := range []byte{0x00, 0x01, 0x7f, 0x80, 0xff} {
			c := bytes.Clone(good)
			c[i] = v
			Decode(c)
		}
	}
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 200000; i++ {
		b := make([]byte, 14+r.Intn(80))
		r.Read(b)
		b[12], b[13] = 0x88, 0xcc
		Decode(b)
	}
}

// The two ID kinds have different subtype lists. A chassis network address is an address, a
// port's interface alias is text, and a subtype that is text for one kind is not for the other.
func TestIDsAreShownByTheirKind(t *testing.T) {
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"chassis IPv4 address", ID{5, []byte{1, 192, 0, 2, 7}}.ChassisString(), "192.0.2.7 (address)"},
		{"chassis IPv6 address", ID{5, append([]byte{2}, netip.MustParseAddr("2001:db8::7").AsSlice()...)}.ChassisString(), "2001:db8::7 (address)"},
		{"port network address", ID{4, []byte{1, 198, 51, 100, 9}}.PortString(), "198.51.100.9 (address)"},
		{"port interface alias", ID{1, []byte("uplink")}.PortString(), "uplink (subtype 1)"},
		{"port interface name", ID{5, []byte("eth0")}.PortString(), "eth0 (subtype 5)"},
		{"chassis interface alias", ID{2, []byte("rack3")}.ChassisString(), "rack3 (subtype 2)"},
		{"chassis MAC", ID{4, []byte{2, 0, 0, 0, 0, 1}}.ChassisString(), "02:00:00:00:00:01 (mac)"},
		{"port MAC", ID{3, []byte{2, 0, 0, 0, 0, 1}}.PortString(), "02:00:00:00:00:01 (mac)"},
		// Controls: the same subtype read as the other kind is not what it was.
		{"subtype 5 as a port's is text, not an address", ID{5, []byte("hostA")}.PortString(), "hostA (subtype 5)"},
		{"an address of the wrong family is hex", ID{5, []byte{2, 192, 0, 2, 7}}.ChassisString(), "02c0000207 (subtype 5)"},
		{"a port's subtype 4 as a chassis' is hex", ID{4, []byte{1, 192, 0, 2, 7}}.ChassisString(), "01c0000207 (subtype 4)"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.name, c.got, c.want)
		}
	}
}
