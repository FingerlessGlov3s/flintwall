package usbphone

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"unicode/utf16"
)

// Kind is which tethering function the device plays.
type Kind string

const (
	RNDIS  Kind = "rndis"
	NCM    Kind = "ncm"
	IPhone Kind = "iphone"
)

// Config is one emulated phone.
type Config struct {
	Kind            Kind
	Vendor, Product uint16
	Serial          string
	Manufacturer    string
	ProductName     string
	// HostMAC is the address the box's side gets from the device: RNDIS's permanent address query,
	// NCM's MAC string, the iPhone's MAC request.
	HostMAC net.HardwareAddr
}

// Endpoints. The interrupt endpoint carries notifications, the bulk pair the frames.
const (
	epInt     = 1 // IN 0x81
	epBulkIn  = 2 // IN 0x82
	epBulkOut = 2 // OUT 0x02
	// The iPhone-style device's pair, on its third interface.
	epPhoneIn  = 4 // IN 0x84
	epPhoneOut = 3 // OUT 0x03
)

// iPhone-style requests, as ipheth sends them (vendor, to the interface).
const (
	iphCmdGetMAC    = 0x00
	iphCmdEnableNCM = 0x04
	iphCmdCarrier   = 0x45
	iphCarrierOn    = 0x04
	iphTxBuf        = 1516
	iphIPAlign      = 2
	// iphConfig is the configuration value with the network function, as an iPhone numbers it.
	iphConfig = 4
)

// device is the emulated device's state, shared by the USB/IP reader and the frame pump.
type device struct {
	cfg Config

	mu      sync.Mutex
	conf    int         // the configuration set, 0 for none
	alt     map[int]int // each interface's alternate setting
	resp    [][]byte    // RNDIS: responses waiting for GET_ENCAPSULATED_RESPONSE
	pending map[uint32][]uint32
	sizes   map[uint32]int32 // each pending request's buffer
	queued  map[uint32][][]byte
	seq     uint16 // NCM: the next NTB's sequence
	log     func(string, ...any)

	wmu sync.Mutex
	w   io.Writer

	// out takes each frame the box sends.
	out func([]byte)

	// Seen counts what reached the device, for the test's checks.
	Requests map[string]int
}

func newDevice(cfg Config, w io.Writer, out func([]byte)) *device {
	return &device{cfg: cfg, alt: map[int]int{}, pending: map[uint32][]uint32{}, sizes: map[uint32]int32{}, queued: map[uint32][][]byte{},
		w: w, out: out, log: func(string, ...any) {}, Requests: map[string]int{}}
}

func (d *device) write(b []byte) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	_, err := d.w.Write(b)
	return err
}

// serve answers the kernel until the connection ends.
func (d *device) serve(r io.Reader) error {
	for {
		c, err := readCommand(r)
		if err != nil {
			return err
		}
		if err := d.handle(c); err != nil {
			return err
		}
	}
}

func (d *device) handle(c *submit) error {
	if c.Command == cmdUnlink {
		return d.unlink(c)
	}
	switch {
	case c.EP == 0:
		data, err := d.control(parseSetup(c.Setup), c.Data)
		if err == errStall {
			return d.write(retSubmitBytes(c.Seq, stStall, nil, 0))
		}
		if err != nil {
			return err
		}
		if parseSetup(c.Setup).in() {
			if len(data) > int(c.Length) {
				data = data[:c.Length]
			}
			if data == nil {
				data = []byte{}
			}
			return d.write(retSubmitBytes(c.Seq, stOK, data, 0))
		}
		return d.write(retSubmitBytes(c.Seq, stOK, nil, len(c.Data)))
	case c.Dir == dirOut:
		d.bulkOut(c.EP, c.Data)
		return d.write(retSubmitBytes(c.Seq, stOK, nil, len(c.Data)))
	default:
		key := c.EP | dirIn<<8
		d.mu.Lock()
		d.pending[key] = append(d.pending[key], c.Seq)
		d.sizes[c.Seq] = c.Length
		d.mu.Unlock()
		return d.pump(key)
	}
}

// unlink cancels a request still waiting, which then gets no other reply.
func (d *device) unlink(c *submit) error {
	d.mu.Lock()
	status := int32(stOK)
	for key, seqs := range d.pending {
		for i, s := range seqs {
			if s == c.Unlinking {
				d.pending[key] = append(seqs[:i:i], seqs[i+1:]...)
				delete(d.sizes, s)
				status = stUnlinks
			}
		}
	}
	d.mu.Unlock()
	return d.write(retUnlinkBytes(c.Seq, status))
}

// queue puts data for the box on an IN endpoint.
func (d *device) queue(ep uint32, b []byte) error {
	key := ep | dirIn<<8
	d.mu.Lock()
	d.queued[key] = append(d.queued[key], b)
	d.mu.Unlock()
	return d.pump(key)
}

// pump completes waiting IN requests with queued data.
func (d *device) pump(key uint32) error {
	for {
		d.mu.Lock()
		if len(d.pending[key]) == 0 || len(d.queued[key]) == 0 {
			d.mu.Unlock()
			return nil
		}
		seq := d.pending[key][0]
		d.pending[key] = d.pending[key][1:]
		b := d.queued[key][0]
		d.queued[key] = d.queued[key][1:]
		size := d.sizes[seq]
		delete(d.sizes, seq)
		d.mu.Unlock()
		if int32(len(b)) > size {
			b = b[:size]
		}
		if err := d.write(retSubmitBytes(seq, stOK, b, 0)); err != nil {
			return err
		}
	}
}

// Send hands one frame to the box, framed as the function frames it.
func (d *device) Send(frame []byte) error {
	d.mu.Lock()
	conf := d.conf
	d.mu.Unlock()
	switch d.cfg.Kind {
	case RNDIS:
		if conf == 0 {
			return nil
		}
		return d.queue(epBulkIn, rndisPacket(frame))
	case NCM:
		d.mu.Lock()
		on := d.alt[1] == 1
		seq := d.seq
		d.seq++
		d.mu.Unlock()
		if !on {
			return nil
		}
		return d.queue(epBulkIn, ncmBlock(seq, frame))
	case IPhone:
		d.mu.Lock()
		on := conf == iphConfig && d.alt[2] == 1
		d.mu.Unlock()
		if !on {
			return nil
		}
		return d.queue(epPhoneIn, append(make([]byte, iphIPAlign), frame...))
	}
	return nil
}

func (d *device) bulkOut(ep uint32, b []byte) {
	switch d.cfg.Kind {
	case RNDIS:
		for _, f := range rndisFrames(b) {
			d.out(f)
		}
	case NCM:
		for _, f := range ncmFrames(b) {
			d.out(f)
		}
	case IPhone:
		if f := iphoneFrame(b); f != nil {
			d.out(f)
		}
	}
}

// control answers a request on endpoint 0.
func (d *device) control(s setup, data []byte) ([]byte, error) {
	d.count(fmt.Sprintf("%02x/%02x", s.ReqType, s.Req))
	switch s.kind() {
	case 0:
		return d.standard(s)
	case 1:
		return d.class(s, data)
	case 2:
		return d.vendor(s)
	}
	return nil, errStall
}

func (d *device) count(k string) {
	d.mu.Lock()
	d.Requests[k]++
	d.mu.Unlock()
}

func (d *device) standard(s setup) ([]byte, error) {
	switch s.Req {
	case 0x06: // GET_DESCRIPTOR
		typ, idx := byte(s.Value>>8), int(s.Value&0xff)
		switch typ {
		case 1:
			return deviceDescriptor(d.cfg), nil
		case 2:
			cs := configurations(d.cfg)
			if idx >= len(cs) {
				return nil, errStall
			}
			return cs[idx], nil
		case 3:
			if idx == 0 {
				return []byte{4, 3, 0x09, 0x04}, nil
			}
			ss := d.strings()
			if idx > len(ss) {
				return nil, errStall
			}
			return stringDescriptor(ss[idx-1]), nil
		}
		return nil, errStall
	case 0x09: // SET_CONFIGURATION
		d.mu.Lock()
		d.conf = int(s.Value)
		d.alt = map[int]int{}
		d.mu.Unlock()
		d.count(fmt.Sprintf("set-configuration %d", s.Value))
		return nil, nil
	case 0x08:
		d.mu.Lock()
		defer d.mu.Unlock()
		return []byte{byte(d.conf)}, nil
	case 0x0b: // SET_INTERFACE
		d.mu.Lock()
		d.alt[int(s.Index)] = int(s.Value)
		d.mu.Unlock()
		if d.cfg.Kind == NCM && s.Index == 1 && s.Value == 1 {
			// The link comes up: the speed, then the connection, on the notification endpoint.
			speed := []byte{0xa1, 0x2a, 0, 0, 0, 0, 8, 0}
			speed = binary.LittleEndian.AppendUint32(speed, 100_000_000)
			speed = binary.LittleEndian.AppendUint32(speed, 50_000_000)
			if err := d.queue(epInt, speed); err != nil {
				return nil, err
			}
			if err := d.queue(epInt, []byte{0xa1, 0x00, 1, 0, 0, 0, 0, 0}); err != nil {
				return nil, err
			}
		}
		return nil, nil
	case 0x0a:
		d.mu.Lock()
		defer d.mu.Unlock()
		return []byte{byte(d.alt[int(s.Index)])}, nil
	case 0x00: // GET_STATUS
		return []byte{0, 0}, nil
	case 0x01, 0x03: // CLEAR_FEATURE, SET_FEATURE
		return nil, nil
	}
	return nil, errStall
}

func (d *device) class(s setup, data []byte) ([]byte, error) {
	switch d.cfg.Kind {
	case RNDIS:
		switch s.Req {
		case 0x00: // SEND_ENCAPSULATED_COMMAND
			if r := d.rndisCommand(data); r != nil {
				d.mu.Lock()
				d.resp = append(d.resp, r)
				d.mu.Unlock()
			}
			return nil, nil
		case 0x01: // GET_ENCAPSULATED_RESPONSE
			d.mu.Lock()
			defer d.mu.Unlock()
			if len(d.resp) == 0 {
				return []byte{0}, nil
			}
			r := d.resp[0]
			d.resp = d.resp[1:]
			return r, nil
		}
	case NCM:
		switch s.Req {
		case 0x80: // GET_NTB_PARAMETERS
			return ntbParameters(), nil
		}
		if !s.in() {
			return nil, nil // SET_ETHERNET_PACKET_FILTER, SET_NTB_INPUT_SIZE and the rest: taken
		}
	}
	return nil, errStall
}

func (d *device) vendor(s setup) ([]byte, error) {
	if d.cfg.Kind != IPhone {
		return nil, errStall
	}
	switch s.Req {
	case iphCmdGetMAC:
		return append([]byte(nil), d.cfg.HostMAC...), nil
	case iphCmdCarrier:
		return []byte{iphCarrierOn}, nil
	case iphCmdEnableNCM:
		// Refused: the driver keeps its legacy framing, which this device plays.
		return nil, errStall
	}
	return nil, errStall
}

func (d *device) strings() []string {
	mac := strings.ToUpper(strings.ReplaceAll(d.cfg.HostMAC.String(), ":", ""))
	return []string{d.cfg.Manufacturer, d.cfg.ProductName, d.cfg.Serial, mac}
}

// Descriptors.

func le16(v uint16) []byte { return []byte{byte(v), byte(v >> 8)} }

func deviceDescriptor(c Config) []byte {
	n := byte(1)
	if c.Kind == IPhone {
		n = 2
	}
	b := []byte{18, 1, 0x00, 0x02, 0, 0, 0, 64}
	b = append(b, le16(c.Vendor)...)
	b = append(b, le16(c.Product)...)
	b = append(b, 0x00, 0x01, 1, 2, 3, n)
	return b
}

func iface(num, alt, eps, class, sub, proto byte) []byte {
	return []byte{9, 4, num, alt, eps, class, sub, proto, 0}
}

func endpoint(addr, attr byte, maxp uint16, interval byte) []byte {
	return append(append([]byte{7, 5, addr, attr}, le16(maxp)...), interval)
}

func config(value byte, parts ...[]byte) []byte {
	var body []byte
	ifaces := 0
	for _, p := range parts {
		if len(p) == 9 && p[1] == 4 && p[3] == 0 {
			ifaces++
		}
		body = append(body, p...)
	}
	h := []byte{9, 2}
	h = append(h, le16(uint16(9+len(body)))...)
	h = append(h, byte(ifaces), value, 0, 0x80, 250)
	return append(h, body...)
}

// configurations is each configuration's whole descriptor, by index.
func configurations(c Config) [][]byte {
	header := []byte{5, 0x24, 0x00, 0x10, 0x01}
	union := []byte{5, 0x24, 0x06, 0, 1}
	switch c.Kind {
	case RNDIS:
		// As Android presents it: the wireless controller class's RNDIS triple.
		return [][]byte{config(1,
			iface(0, 0, 1, 0xe0, 0x01, 0x03), header, []byte{5, 0x24, 0x01, 0, 1}, []byte{4, 0x24, 0x02, 0}, union,
			endpoint(0x80|epInt, 3, 8, 9),
			iface(1, 0, 2, 0x0a, 0, 0), endpoint(0x80|epBulkIn, 2, 512, 0), endpoint(epBulkOut, 2, 512, 0))}
	case NCM:
		ether := append([]byte{13, 0x24, 0x0f, 4, 0, 0, 0, 0}, le16(1514)...)
		ether = append(ether, 0, 0, 0)
		return [][]byte{config(1,
			iface(0, 0, 1, 0x02, 0x0d, 0x00), header, union, ether, []byte{6, 0x24, 0x1a, 0x00, 0x01, 0},
			endpoint(0x80|epInt, 3, 16, 9),
			iface(1, 0, 0, 0x0a, 0, 0x01),
			iface(1, 1, 2, 0x0a, 0, 0x01), endpoint(0x80|epBulkIn, 2, 512, 0), endpoint(epBulkOut, 2, 512, 0))}
	case IPhone:
		// The first configuration, which the kernel chooses, has no network function; the one with it
		// is numbered as an iPhone numbers it.
		return [][]byte{
			config(1, iface(0, 0, 0, 0x06, 0x01, 0x01)),
			config(iphConfig, iface(0, 0, 0, 0x06, 0x01, 0x01), iface(1, 0, 0, 0xff, 0xfe, 0x02),
				iface(2, 0, 0, 0xff, 0xfd, 0x01),
				iface(2, 1, 2, 0xff, 0xfd, 0x01), endpoint(0x80|epPhoneIn, 2, 512, 0), endpoint(epPhoneOut, 2, 512, 0)),
		}
	}
	return nil
}

func stringDescriptor(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := []byte{byte(2 + 2*len(u)), 3}
	for _, r := range u {
		b = append(b, le16(r)...)
	}
	return b
}
