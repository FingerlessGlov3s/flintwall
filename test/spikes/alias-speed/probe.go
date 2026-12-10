package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// The probe sends UDP from many source addresses, spread across the set and on its boundaries, out
// of one namespace and receives in another, one sequence number at a time. Sender and receiver are
// one process, so every packet has a send time and a receive time on one clock, and every missing
// packet is known by number. An update command runs part way through.
//
// Classes: in stays in the set (seeing one is a leak), out stays out (missing one is a false block
// or queue loss, which the kernel counter separates), add joins, del leaves.

const probePort = 9999

func monoNow() int64 {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

// inNS runs f on a thread moved into the named namespace, then lets the thread go.
func inNS(name string, f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		fd, err := unix.Open("/var/run/netns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			errc <- err
			return
		}
		defer unix.Close(fd)
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			errc <- err
			return
		}
		errc <- f()
	}()
	return <-errc
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func packetSocket(ns, ifname string, rcvbuf int) (int, *net.Interface, error) {
	var fd int
	var ifi *net.Interface
	err := inNS(ns, func() error {
		var err error
		ifi, err = net.InterfaceByName(ifname)
		if err != nil {
			return err
		}
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
		if err != nil {
			return err
		}
		if rcvbuf > 0 {
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, rcvbuf); err != nil {
				return err
			}
		}
		return unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index})
	})
	return fd, ifi, err
}

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// frame builds an Ethernet, IP and UDP frame. The sequence number lives at the end of the payload.
func frame(dstMAC, srcMAC net.HardwareAddr, src, dst netip.Addr, sport uint16, size int) []byte {
	const payload = 18
	var b []byte
	b = append(b, dstMAC...)
	b = append(b, srcMAC...)
	if src.Is4() {
		b = append(b, 0x08, 0x00)
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+8+payload))
		ip[6] = 0x40
		ip[8] = 64
		ip[9] = 17
		s, d := src.As4(), dst.As4()
		copy(ip[12:], s[:])
		copy(ip[16:], d[:])
		binary.BigEndian.PutUint16(ip[10:], csum(ip))
		b = append(b, ip...)
	} else {
		b = append(b, 0x86, 0xdd)
		ip := make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(8+payload))
		ip[6] = 17
		ip[7] = 64
		s, d := src.As16(), dst.As16()
		copy(ip[8:], s[:])
		copy(ip[24:], d[:])
		b = append(b, ip...)
	}
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], probePort)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+payload))
	b = append(b, udp...)
	b = append(b, make([]byte, payload)...)
	return b
}

type source struct {
	class byte
	frame []byte
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	srcNS := fs.String("src-ns", "fwa-client", "sending namespace")
	srcIf := fs.String("src-if", "c0", "sending interface")
	dstNS := fs.String("dst-ns", "fwa-net", "receiving namespace")
	dstIf := fs.String("dst-if", "n0", "receiving interface")
	gwMAC := fs.String("gw-mac", "", "MAC of the firewall's interface")
	dstIP := fs.String("dst", "10.2.0.2", "destination address")
	sources := fs.String("sources", "", "classes file")
	rate := fs.Int("rate", 40000, "packets per second. 0 is as fast as possible")
	dur := fs.Float64("dur", 10, "seconds of traffic")
	at := fs.Float64("at", 2, "seconds in that the command starts")
	spin := fs.Bool("spin", false, "busy-wait between sends, for evenly spaced packets")
	fs.Parse(args)
	cmdArgs := fs.Args()

	mac, err := net.ParseMAC(*gwMAC)
	if err != nil {
		return err
	}
	dst := netip.MustParseAddr(*dstIP)
	tx, txIf, err := packetSocket(*srcNS, *srcIf, 0)
	if err != nil {
		return fmt.Errorf("tx socket: %w", err)
	}
	rx, _, err := packetSocket(*dstNS, *dstIf, 1<<27)
	if err != nil {
		return fmt.Errorf("rx socket: %w", err)
	}

	var srcs []source
	f, err := os.Open(*sources)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		a := netip.MustParseAddr(p[1])
		srcs = append(srcs, source{p[0][0], frame(mac, txIf.HardwareAddr, a, dst, uint16(1024+len(srcs)%50000), 64)})
	}
	f.Close()
	if len(srcs) == 0 {
		return fmt.Errorf("no sources")
	}
	counts := map[byte]int{}
	for _, s := range srcs {
		counts[s.class]++
	}

	maxPkts := int(float64(max(*rate, 1000000)) * (*dur + 1))
	if *rate > 0 {
		maxPkts = int(float64(*rate) * (*dur + 1))
	}
	sendNs := make([]int64, maxPkts)
	recvNs := make([]int64, maxPkts)
	var stop atomic.Bool
	var received atomic.Int64

	// Receiver
	rxDone := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(rxDone)
		buf := make([]byte, 2048)
		tv := unix.NsecToTimeval(200e6)
		unix.SetsockoptTimeval(rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		for {
			n, _, err := unix.Recvfrom(rx, buf, 0)
			now := monoNow()
			if err != nil {
				if stop.Load() {
					return
				}
				continue
			}
			var off int
			switch {
			case n >= 14+20+8+18 && buf[12] == 0x08 && buf[13] == 0x00:
				off = 14 + 20
			case n >= 14+40+8+18 && buf[12] == 0x86 && buf[13] == 0xdd:
				off = 14 + 40
			default:
				continue
			}
			if binary.BigEndian.Uint16(buf[off+2:]) != probePort {
				continue
			}
			seq := binary.BigEndian.Uint64(buf[off+8:])
			if seq < uint64(len(recvNs)) && recvNs[seq] == 0 {
				recvNs[seq] = now
				received.Add(1)
			}
		}
	}()

	// Sender
	start := monoNow()
	var sent atomic.Int64
	txDone := make(chan int64)
	go func() {
		runtime.LockOSThread()
		durNs := int64(*dur * 1e9)
		var seq int64
		for {
			now := monoNow()
			if now-start >= durNs || seq >= int64(maxPkts) {
				break
			}
			due := seq + 1
			if *rate > 0 {
				due = (now - start) * int64(*rate) / 1e9
			} else {
				due = seq + 64
			}
			if due <= seq {
				if !*spin {
					time.Sleep(50 * time.Microsecond)
				}
				continue
			}
			for seq < due && seq < int64(maxPkts) {
				s := &srcs[seq%int64(len(srcs))]
				binary.BigEndian.PutUint64(s.frame[len(s.frame)-18:], uint64(seq))
				sendNs[seq] = monoNow()
				if _, err := unix.Write(tx, s.frame); err != nil {
					sendNs[seq] = -1 // the local queue refused it
				}
				seq++
			}
		}
		sent.Store(seq)
		txDone <- seq
	}()

	// The update, part way through
	var u0, u1 int64
	cmdOut := ""
	var cmdErr error
	if len(cmdArgs) > 0 {
		time.Sleep(time.Duration(*at * float64(time.Second)))
		cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
		u0 = monoNow()
		o, e := cmd.CombinedOutput()
		u1 = monoNow()
		cmdOut, cmdErr = strings.TrimSpace(string(o)), e
	}
	total := <-txDone
	time.Sleep(300 * time.Millisecond)
	stop.Store(true)
	<-rxDone

	analyse(srcs, counts, sendNs[:total], recvNs[:total], u0, u1, start)
	if cmdErr != nil {
		fmt.Printf("cmd_err=%q\n", cmdErr.Error())
	}
	if cmdOut != "" {
		fmt.Printf("cmd_out: %s\n", strings.ReplaceAll(cmdOut, "\n", " | "))
	}
	return nil
}

func us(ns int64) int64 { return ns / 1000 }

func analyse(srcs []source, counts map[byte]int, sendNs, recvNs []int64, u0, u1, start int64) {
	n := int64(len(srcs))
	total := int64(len(sendNs))
	stat := map[byte]*struct {
		sent, got  int64
		firstGot   int64
		lastGot    int64
		firstMiss  int64
		lastMiss   int64
		longestRun int64 // consecutive missing, in this class
		runStart   int64
		runLen     int64
	}{}
	for _, c := range []byte{'i', 'o', 'a', 'd'} {
		stat[c] = &struct {
			sent, got  int64
			firstGot   int64
			lastGot    int64
			firstMiss  int64
			lastMiss   int64
			longestRun int64
			runStart   int64
			runLen     int64
		}{firstGot: -1, lastGot: -1, firstMiss: -1, lastMiss: -1}
	}
	refused := int64(0)
	for seq := int64(0); seq < total; seq++ {
		c := srcs[seq%n].class
		s := stat[c]
		if sendNs[seq] == -1 {
			refused++
			continue
		}
		s.sent++
		t := sendNs[seq]
		if recvNs[seq] != 0 {
			s.got++
			if s.firstGot < 0 {
				s.firstGot = t
			}
			s.lastGot = t
			s.runLen = 0
		} else {
			if s.firstMiss < 0 {
				s.firstMiss = t
			}
			s.lastMiss = t
			s.runLen++
			if s.runLen > s.longestRun {
				s.longestRun = s.runLen
			}
		}
	}
	rel := func(t int64) int64 {
		if t < 0 {
			return -1
		}
		base := u0
		if base == 0 {
			base = start
		}
		return us(t - base)
	}
	durSec := float64(sendNs[total-1]-start) / 1e9
	fmt.Printf("sent=%d rate_pps=%.0f refused=%d sources=%d update_ms=%.1f\n", total, float64(total)/durSec, refused, n, float64(u1-u0)/1e6)
	in, out, add, del := stat['i'], stat['o'], stat['a'], stat['d']
	fmt.Printf("in: sent=%d LEAKED=%d first_us=%d last_us=%d\n", in.sent, in.got, rel(in.firstGot), rel(in.lastGot))
	fmt.Printf("out: sent=%d missing=%d longest_run=%d first_miss_us=%d last_miss_us=%d\n", out.sent, out.sent-out.got, out.longestRun, rel(out.firstMiss), rel(out.lastMiss))
	// add sources pass, then stop: atomic means the last pass comes before the first miss.
	if add.sent > 0 {
		fmt.Printf("add: sent=%d passed=%d first_miss_us=%d last_pass_us=%d spread_us=%d\n", add.sent, add.got, rel(add.firstMiss), rel(add.lastGot), us(add.lastGot-add.firstMiss))
	}
	// del sources are blocked, then pass: atomic means the last miss comes before the first pass.
	if del.sent > 0 {
		fmt.Printf("del: sent=%d passed=%d last_miss_us=%d first_pass_us=%d spread_us=%d\n", del.sent, del.got, rel(del.lastMiss), rel(del.firstGot), us(del.lastMiss-del.firstGot))
	}

	// Forwarding: gaps between arrivals, and one-way latency, before, during and after.
	type win struct {
		lat             []int64
		maxGap, lastRx  int64
		count           int64
		sentOut, gotOut int64
	}
	var w [3]win
	type rx struct{ r, s int64 }
	arr := make([]rx, 0, total)
	for seq := int64(0); seq < total; seq++ {
		if recvNs[seq] != 0 {
			arr = append(arr, rx{recvNs[seq], sendNs[seq]})
		}
		if srcs[seq%n].class == 'o' && sendNs[seq] != -1 {
			i := winOf(sendNs[seq], u0, u1)
			w[i].sentOut++
			if recvNs[seq] != 0 {
				w[i].gotOut++
			}
		}
	}
	slices.SortFunc(arr, func(a, b rx) int { return int(a.r - b.r) })
	var last int64
	for _, a := range arr {
		i := winOf(a.r, u0, u1)
		w[i].lat = append(w[i].lat, a.r-a.s)
		w[i].count++
		if last != 0 && a.r-last > w[i].maxGap {
			w[i].maxGap = a.r - last
		}
		last = a.r
	}
	for i, name := range []string{"before", "during", "after"} {
		l := w[i].lat
		if len(l) == 0 {
			continue
		}
		slices.Sort(l)
		fmt.Printf("%s: rx=%d out_sent=%d out_got=%d max_gap_us=%d lat_p50_us=%d lat_p99_us=%d lat_max_us=%d\n",
			name, w[i].count, w[i].sentOut, w[i].gotOut, us(w[i].maxGap), us(l[len(l)/2]), us(l[len(l)*99/100]), us(l[len(l)-1]))
	}
}

func winOf(t, u0, u1 int64) int {
	if u0 == 0 || t < u0 {
		return 0
	}
	if t <= u1 {
		return 1
	}
	return 2
}
