//go:build linux

package fw

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	nflog "github.com/florianl/go-nflog/v2"
	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// The core opens and configures the connection log's two netlink sockets, as that needs
// CAP_NET_ADMIN, and hands them to flintwall-connlog, which reads them (A-765, A-802).

// socketBuffer holds a burst: a connection's messages are small, and what falls behind is lost. It's
// forced past net.core.rmem_max (SO_RCVBUFFORCE, as the core has CAP_NET_ADMIN), which is 208 KiB by
// default and silently caps an ordinary request.
const socketBuffer = 32 << 20

// The log group's messages come in batches: up to logBatch, or what's waited 10 ms, in buffers of
// logBufSize, rather than a datagram each. A record waits that much longer at most.
const (
	logBatch   = 64
	logTimeout = 1 // hundredths of a second
	logBufSize = 64 << 10
)

// NFLOG's config numbers, from linux/netfilter/nfnetlink_log.h, and conntrack's event groups.
const (
	nfulnlMsgConfig   = 1
	nfulaCfgCmd       = 1
	nfulaCfgMode      = 2
	nfulaCfgNlbufsiz  = 3
	nfulaCfgTimeout   = 4
	nfulaCfgQthresh   = 5
	nfulaCfgFlags     = 6
	nfulnlCfgCmdBind  = 1
	nfulnlCopyPacket  = 2
	nfulnlCfgFSeq     = 0x0001
	nfulnlCfgFConntrk = 0x0004
	nfnlgrpCtNew      = 1
	nfnlgrpCtDestroy  = 3
)

func nlAttr(t uint16, v []byte) []byte {
	l := 4 + len(v)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(l))
	binary.NativeEndian.PutUint16(b[2:4], t)
	copy(b[4:], v)
	return b
}

// netfilterSocket is a netlink socket to netfilter, joined to groups, with its receive buffer forced
// to size. It says what the kernel gave, which the log's status shows.
func netfilterSocket(groups uint32) (fd, rcvbuf int, err error) {
	fd, err = unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, 0, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return -1, 0, err
	}
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBuffer) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, socketBuffer)
	}
	rcvbuf, _ = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	return fd, rcvbuf, nil
}

// nflogConfig sends one config message for a group and reads its acknowledgement.
func nflogConfig(fd int, seq uint32, group uint16, attrs ...[]byte) error {
	body := []byte{unix.AF_UNSPEC, 0}
	body = binary.BigEndian.AppendUint16(body, group)
	for _, a := range attrs {
		body = append(body, a...)
	}
	msg := make([]byte, unix.NLMSG_HDRLEN, unix.NLMSG_HDRLEN+len(body))
	binary.NativeEndian.PutUint32(msg[0:4], uint32(unix.NLMSG_HDRLEN+len(body)))
	binary.NativeEndian.PutUint16(msg[4:6], nfnlSubsysULOG<<8|nfulnlMsgConfig)
	binary.NativeEndian.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	msg = append(msg, body...)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		code, found := int32(0), false
		netlinkMessages(buf[:n], func(typ, _ uint16, payload []byte) {
			if typ == unix.NLMSG_ERROR && len(payload) >= 4+nlmsgHdrLen && binary.NativeEndian.Uint32(payload[4+8:4+12]) == seq {
				code, found = int32(binary.NativeEndian.Uint32(payload[0:4])), true
			}
		})
		if !found {
			continue
		}
		if code != 0 {
			return syscall.Errno(-code)
		}
		return nil
	}
}

// openLogGroup binds the connection log's group, for flintwall-connlog to read: packets cut to what
// it reads (nflogHeaderNeeds), the group's sequence numbers so a loss is counted exactly, and the
// connection attached, which a record can't do without.
func openLogGroup(group uint16) (fd, rcvbuf int, err error) {
	fd, rcvbuf, err = netfilterSocket(0)
	if err != nil {
		return -1, 0, err
	}
	steps := [][]byte{
		nlAttr(nfulaCfgCmd, []byte{nfulnlCfgCmdBind}),
		nlAttr(nfulaCfgMode, append(binary.BigEndian.AppendUint32(nil, nflogHeaderNeeds), nfulnlCopyPacket, 0)),
		nlAttr(nfulaCfgNlbufsiz, binary.BigEndian.AppendUint32(nil, logBufSize)),
		nlAttr(nfulaCfgQthresh, binary.BigEndian.AppendUint32(nil, logBatch)),
		nlAttr(nfulaCfgTimeout, binary.BigEndian.AppendUint32(nil, logTimeout)),
		nlAttr(nfulaCfgFlags, binary.BigEndian.AppendUint16(nil, nfulnlCfgFSeq|nfulnlCfgFConntrk)),
	}
	for i, s := range steps {
		if err := nflogConfig(fd, uint32(i+1), group, s); err != nil {
			unix.Close(fd)
			return -1, 0, fmt.Errorf("nflog group %d, config step %d: %w", group, i+1, err)
		}
	}
	return fd, rcvbuf, nil
}

// Listen runs the connection log's helper until ctx ends, and not while connection-log is off
// (A-768): flintwall-connlog is its only engine (A-802). The helper is started again whenever it
// stops (supervise), and a change of connection-log stops or starts it.
func (c *ConnLog) Listen(ctx context.Context) {
	c.mu.Lock()
	if c.moved == nil {
		c.moved = make(chan struct{}, 1)
	}
	moved := c.moved
	c.mu.Unlock()
	for ctx.Err() == nil {
		on := c.running()
		sub, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			if on {
				c.helper.run(sub, c.o.Log)
			}
		}()
		// Only a change goes over: a reading that leaves it where it was doesn't stop the helper.
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
			case <-moved:
			}
			if c.running() != on {
				break
			}
		}
		cancel()
		<-done
	}
}

func addrOf(a netip.Addr) netip.Addr { return a.Unmap() }

func flowTuples(f *conntrack.Flow) (orig, reply tuple) {
	o, r := f.TupleOrig, f.TupleReply
	orig = tuple{src: addrOf(o.IP.SourceAddress), dst: addrOf(o.IP.DestinationAddress), proto: o.Proto.Protocol, sp: o.Proto.SourcePort, dp: o.Proto.DestinationPort}
	reply = tuple{src: addrOf(r.IP.SourceAddress), dst: addrOf(r.IP.DestinationAddress), proto: r.Proto.Protocol, sp: r.Proto.SourcePort, dp: r.Proto.DestinationPort}
	return orig, reply
}

// ifName resolves an index when the message arrives, as a PPP interface's changes on each reconnect.
func ifName(p *uint32) string {
	if p == nil || *p == 0 {
		return ""
	}
	// Asking is a dump of every link, so what's known is kept for a few seconds. A reconnect's new
	// index is a miss, and an index isn't reused that soon.
	now := time.Now()
	ifNames.Lock()
	defer ifNames.Unlock()
	if e, ok := ifNames.m[*p]; ok && now.Sub(e.at) < 5*time.Second {
		return e.name
	}
	name := fmt.Sprintf("if%d", *p)
	if ifi, err := net.InterfaceByIndex(int(*p)); err == nil {
		name = ifi.Name
	}
	if len(ifNames.m) > 4096 {
		clear(ifNames.m)
	}
	ifNames.m[*p] = ifNameEntry{name, now}
	return name
}

type ifNameEntry struct {
	name string
	at   time.Time
}

var ifNames = struct {
	sync.Mutex
	m map[uint32]ifNameEntry
}{m: map[uint32]ifNameEntry{}}

// ListenGroup reads the operator's log group, until /log arrives to take it.
func (c *ConnLog) ListenGroup(ctx context.Context, group uint16) error {
	nf, err := nflog.Open(&nflog.Config{Group: group, Copymode: nflog.CopyPacket, Bufsize: 128})
	if err != nil {
		return err
	}
	defer nf.Close()
	if err := nf.RegisterWithErrorFunc(ctx, func(a nflog.Attribute) int {
		l := LogLine{}
		if a.Prefix != nil {
			l.Prefix = strings.TrimRight(*a.Prefix, "\x00 ")
		}
		l.In, l.Out = ifName(a.InDev), ifName(a.OutDev)
		if a.Payload != nil {
			l.Src, l.Dst, l.Protocol = packetAddrs(*a.Payload)
		}
		c.addLogLine(l)
		return 0
	}, func(error) int {
		c.mu.Lock()
		c.lostLines++
		c.mu.Unlock()
		return 0
	}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func packetAddrs(b []byte) (src, dst, proto string) {
	if len(b) >= 20 && b[0]>>4 == 4 {
		s, _ := netip.AddrFromSlice(b[12:16])
		d, _ := netip.AddrFromSlice(b[16:20])
		return s.String(), d.String(), protoWord(b[9])
	}
	if len(b) >= 40 && b[0]>>4 == 6 {
		s, _ := netip.AddrFromSlice(b[8:24])
		d, _ := netip.AddrFromSlice(b[24:40])
		return s.String(), d.String(), protoWord(b[6])
	}
	return "", "", ""
}

// connFlags builds the letters column.
func connFlags(f *conntrack.Flow) string {
	var b strings.Builder
	st := f.Status
	if st.Assured() {
		b.WriteByte('A')
	}
	if st.SeenReply() {
		b.WriteByte('R')
	}
	if st.Expected() {
		b.WriteByte('E')
	}
	if st.Dying() {
		b.WriteByte('D')
	}
	if st.Offload() {
		b.WriteByte('O')
	}
	if st&statusHWOffload != 0 {
		b.WriteByte('H')
	}
	if st.SrcNAT() {
		b.WriteByte('s')
	}
	if st.DstNAT() {
		b.WriteByte('d')
	}
	if f.Helper.Name != "" {
		b.WriteByte('T')
	}
	return b.String()
}

// statusHWOffload is IPS_HW_OFFLOAD, which the library has no name for.
const statusHWOffload = conntrack.Status(1 << 15)

var tcpStates = []string{"none", "syn-sent", "syn-recv", "established", "fin-wait", "close-wait", "last-ack", "time-wait", "close", "syn-sent2"}

// ctGetType is IPCTNL_MSG_CT_GET, a dump's request and the type of every entry it answers with, and
// ctNewType IPCTNL_MSG_CT_NEW, the type an event's entry has.
const ctGetType, ctNewType = 1, 0

// errCTDumpInterrupted is a walk the kernel marked interrupted (NLM_F_DUMP_INTR): the table changed under
// it, so an entry may have been missed or handed over twice. It is a view's "changing" error, which the
// caller tries again; a purge walks again itself (A-4069).
var errCTDumpInterrupted = fmt.Errorf("%w: the kernel's connection table changed under the read, so an entry may have been missed or read twice", recon.ErrViewChanging)

// walkTries is how many walks a purge, a count or a resync makes before it says the table would not hold still.
const walkTries = 3

// walkFlows reads the live table one netlink batch at a time and hands fn each entry, so a full
// table is never all in memory: as a []Flow, a million entries cost the core gigabytes, and
// /firewall/connection's read of 1.58 million had it killed for memory (A-817). fn returning false
// stops handing entries over, though the dump is read to its end. A dump the kernel marked
// interrupted ends with errCTDumpInterrupted, after every entry it did hand over.
func walkFlows(fn func(*conntrack.Flow) bool) error {
	return dumpWalk(netfilter.NFSubsysCTNetlink, nil, func(ev *conntrack.Event) bool {
		if ev.Flow != nil {
			return fn(ev.Flow)
		}
		return true
	})
}

// dumpWalk is walkDump; tests replace it.
var dumpWalk = walkDump

// walkDump is a ctnetlink dump of a subsystem (the table, or the expectations), with the request's
// attributes (a status filter), read as walkFlows reads it and with the kernel's interrupted mark
// looked at, which the library's own dumps never do.
func walkDump(sub netfilter.SubsystemID, attrs []netfilter.Attribute, fn func(*conntrack.Event) bool) error {
	nl, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return err
	}
	defer nl.Close()
	req, err := netfilter.MarshalNetlink(netfilter.Header{
		SubsystemID: sub,
		MessageType: ctGetType,
		Family:      netfilter.ProtoUnspec, // both families
		Flags:       netlink.Request | netlink.Dump,
	}, attrs)
	if err != nil {
		return err
	}
	if _, err := nl.Send(req); err != nil {
		return err
	}
	more, interrupted := true, false
	for m, err := range nl.ReceiveIter() {
		if err != nil {
			return err
		}
		if m.Header.Flags&netlink.DumpInterrupted != 0 {
			interrupted = true
		}
		if !more {
			continue
		}
		// A dump answers with its request's type, which the library's decoder takes only as an
		// event's: the entry is the same either way.
		m.Header.Type = m.Header.Type&^0xff | ctNewType
		var ev conntrack.Event
		if err := ev.Unmarshal(m); err != nil {
			return fmt.Errorf("conntrack dump: %w", err)
		}
		more = fn(&ev)
	}
	if interrupted {
		return errCTDumpInterrupted
	}
	return nil
}

// offloadFilter is the dump's request for offloaded entries alone: the kernel filters on the status bit.
func offloadFilter() []netfilter.Attribute {
	return []netfilter.Attribute{
		{Type: 3, Data: netfilter.Uint32Bytes(uint32(conntrack.StatusOffload))},  // CTA_STATUS
		{Type: 26, Data: netfilter.Uint32Bytes(uint32(conntrack.StatusOffload))}, // CTA_STATUS_MASK
	}
}

// walkOffloaded hands fn each offloaded entry, and the interrupted mark as walkFlows does.
func walkOffloaded(fn func(*conntrack.Flow)) error {
	return dumpWalk(netfilter.NFSubsysCTNetlink, offloadFilter(), func(ev *conntrack.Event) bool {
		if ev.Flow != nil && ev.Flow.Status.Offload() {
			fn(ev.Flow)
		}
		return true
	})
}

// walkConnections is walkFlows as Conns. An expected entry's MasterHelper isn't known until the
// walk's end, as its master may come after it: the map returned names each helper's connections,
// for resolveMaster.
func walkConnections(fn func(*Conn) bool) (map[tuple]string, error) {
	now := time.Now()
	helperOf := map[tuple]string{}
	err := walkFlows(func(f *conntrack.Flow) bool {
		if f.Helper.Name != "" {
			o, _ := flowTuples(f)
			helperOf[o] = f.Helper.Name
		}
		c := connOf(f, now)
		return fn(&c)
	})
	if err != nil {
		return nil, err
	}
	return helperOf, nil
}

// connOf is one entry, as Conn has it, with its master's tuple for resolveMaster.
func connOf(f *conntrack.Flow, now time.Time) Conn {
	o, r := flowTuples(f)
	c := Conn{
		Protocol: protoWord(o.proto), ProtoNum: o.proto, Src: o.src, SrcPort: o.sp, Dst: o.dst, DstPort: o.dp,
		ReplySrc: r.src, ReplySrcPort: r.sp, ReplyDst: r.dst, ReplyDstPort: r.dp,
		SrcNAT: f.Status.SrcNAT(), DstNAT: f.Status.DstNAT(), Timeout: f.Timeout,
		OrigBytes: f.CountersOrig.Bytes, OrigPackets: f.CountersOrig.Packets, ReplyBytes: f.CountersReply.Bytes, ReplyPackets: f.CountersReply.Packets,
		Mark: f.Mark, Zone: f.Zone, Assured: f.Status.Assured(), SeenReply: f.Status.SeenReply(), Confirmed: f.Status.Confirmed(), Dying: f.Status.Dying(), Expected: f.Status.Expected(),
		Offload: f.Status.Offload(), HWOffload: f.Status&statusHWOffload != 0, Flags: connFlags(f), ID: f.ID,
		ICMPType: f.TupleOrig.Proto.ICMPType, ICMPCode: f.TupleOrig.Proto.ICMPCode, ICMPID: f.TupleOrig.Proto.ICMPID,
		Helper: f.Helper.Name,
	}
	if m := f.TupleMaster; m.IP.SourceAddress.IsValid() {
		c.master = tuple{src: addrOf(m.IP.SourceAddress), dst: addrOf(m.IP.DestinationAddress), proto: m.Proto.Protocol, sp: m.Proto.SourcePort, dp: m.Proto.DestinationPort}
	}
	c.Age = -1 // not known until the kernel's timestamp is on
	if !f.Timestamp.Start.IsZero() {
		c.Age = int64(now.Sub(f.Timestamp.Start).Seconds())
	}
	if f.ProtoInfo.TCP != nil && int(f.ProtoInfo.TCP.State) < len(tcpStates) {
		c.TCPState = tcpStates[f.ProtoInfo.TCP.State]
	}
	return c
}

// killBatch is how many entries killWalk holds before it deletes them.
const killBatch = 2048

// killWalk ends the connections match says, in one walk of the table: each is deleted by its own
// tuples, as the walk reaches it, a batch at a time, so only a batch is held and an id that two
// entries share ends only the one that matched. It says how many matched and how many
// went; one that ended on its own meanwhile isn't an error.
var killWalk = func(match func(*Conn) bool) (matched, killed int, err error) {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	now := time.Now()
	batch := make([]conntrack.Flow, 0, killBatch)
	var first error
	flush := func() {
		n, e := deleteOn(conn, batch)
		killed += n
		if first == nil {
			first = e
		}
		batch = batch[:0]
	}
	// A walk the kernel marked interrupted may have missed an entry: the purge walks again, finding only
	// what is left, up to walkTries, and says so if the table never held still.
	for try := 1; ; try++ {
		err = walkFlows(func(f *conntrack.Flow) bool {
			c := connOf(f, now)
			if !match(&c) {
				return true
			}
			matched++
			// Both tuples, as the library takes the message's family from them. With one, an IPv6
			// delete goes as IPv4 and finds nothing.
			batch = append(batch, conntrack.Flow{TupleOrig: f.TupleOrig, TupleReply: f.TupleReply, Zone: f.Zone})
			if len(batch) == killBatch {
				flush()
			}
			return true
		})
		flush()
		if !errors.Is(err, errCTDumpInterrupted) || try == walkTries {
			break
		}
	}
	if errors.Is(err, errCTDumpInterrupted) {
		err = fmt.Errorf("%d ended, and some that match may be left: %w", killed, err)
	}
	if err == nil {
		err = first
	}
	return matched, killed, err
}

// deleteFlows deletes each entry by its tuples. One that ended on its own meanwhile isn't an error.
func deleteFlows(del []conntrack.Flow) (int, error) {
	if len(del) == 0 {
		return 0, nil
	}
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return deleteOn(conn, del)
}

// deleteOn is deleteFlows on a connection the caller has.
func deleteOn(conn *conntrack.Conn, del []conntrack.Flow) (int, error) {
	n := 0
	var first error
	for _, f := range del {
		switch err := conn.Delete(f); {
		case err == nil:
			n++
		case errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT):
		case first == nil:
			first = err
		}
	}
	return n, first
}

// endOffloaded deletes the offloaded entries e says end, and says how many went (A-816, A-2104).
// Only offloaded entries are read: the kernel filters the dump on the offload bit, so a full table of
// others costs nothing here.
var endOffloaded = func(e offloadEnd) (int, error) {
	ended := 0
	for try := 1; ; try++ {
		var del []conntrack.Flow
		tally := map[string]int{}
		err := walkOffloaded(func(f *conntrack.Flow) {
			why := e.reason(f.Mark&fwschema.CTZonesMask, f.ID, f.TupleOrig.IP.SourceAddress)
			tally[cmp.Or(why, "kept")]++
			if why != "" {
				del = append(del, conntrack.Flow{TupleOrig: f.TupleOrig, TupleReply: f.TupleReply, Zone: f.Zone})
			}
		})
		if err != nil && !errors.Is(err, errCTDumpInterrupted) {
			return ended, err
		}
		n, derr := deleteFlows(del)
		ended += n
		if derr != nil {
			return ended, derr
		}
		// The tally is the last walk's: what was found where, not a sum of walks.
		if e.Tally != nil {
			clear(e.Tally)
			for k, v := range tally {
				e.Tally[k] = v
			}
		}
		if err == nil {
			return ended, nil
		}
		if try == walkTries {
			return ended, fmt.Errorf("%d offloaded connections ended, and some may be left: %w", ended, err)
		}
	}
}

// countOffloaded counts the offloaded entries, reading only those (A-816).
func countOffloaded() (int, error) {
	var err error
	for try := 0; try < walkTries; try++ {
		n := 0
		if err = walkOffloaded(func(*conntrack.Flow) { n++ }); err == nil {
			return n, nil
		}
		if !errors.Is(err, errCTDumpInterrupted) {
			break
		}
	}
	// A count the table would not hold still for is not a count: the caller leaves it out with why.
	return 0, err
}

// netlinkConntrackStats is conntrack's per-CPU counters from ctnetlink, summed, under the names
// /proc/net/stat/nf_conntrack gives them (A-818).
func netlinkConntrackStats() (map[string]uint64, error) {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	cpus, err := conn.Stats()
	if err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	for _, c := range cpus {
		out["found"] += uint64(c.Found)
		out["invalid"] += uint64(c.Invalid)
		out["ignore"] += uint64(c.Ignore)
		out["insert"] += uint64(c.Insert)
		out["insert-failed"] += uint64(c.InsertFailed)
		out["drop"] += uint64(c.Drop)
		out["early-drop"] += uint64(c.EarlyDrop)
		out["error"] += uint64(c.Error)
		out["search-restart"] += uint64(c.SearchRestart)
	}
	return out, nil
}

// flushConnections empties the table.
func flushConnections() error {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Flush()
}

// dumpExpectations reads conntrack's expectations, as `conntrack -L expect` does.
func dumpExpectations() ([]Expectation, error) {
	var exps []conntrack.Expect
	var err error
	for try := 0; try < walkTries; try++ {
		exps = exps[:0]
		err = dumpWalk(netfilter.NFSubsysCTNetlinkExp, nil, func(ev *conntrack.Event) bool {
			if ev.Expect != nil {
				exps = append(exps, *ev.Expect)
			}
			return true
		})
		if !errors.Is(err, errCTDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	out := make([]Expectation, 0, len(exps))
	for _, x := range exps {
		t, m := x.Tuple, x.TupleMaster
		out = append(out, Expectation{Helper: x.HelpName, Timeout: x.Timeout,
			Protocol: protoWord(t.Proto.Protocol), Src: addrOf(t.IP.SourceAddress), Dst: addrOf(t.IP.DestinationAddress), SrcPort: t.Proto.SourcePort, DstPort: t.Proto.DestinationPort,
			Master: fmt.Sprintf("%s %s -> %s", protoWord(m.Proto.Protocol), netip.AddrPortFrom(addrOf(m.IP.SourceAddress), m.Proto.SourcePort), netip.AddrPortFrom(addrOf(m.IP.DestinationAddress), m.Proto.DestinationPort))})
	}
	return out, nil
}
