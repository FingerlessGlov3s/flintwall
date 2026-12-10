//go:build linux

package nettest

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// helperLab is a LAN host and a WAN host through the box, with LAN -> WAN rules a test sets and no
// rule at all from the WAN, so anything coming in from there is denied unless a helper expects it.
type helperLab struct {
	b        *Box
	lan, wan *fwHost
	rows     []struct{ path, id string }
}

func newHelperLab(t *testing.T) *helperLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.apply()
	return &helperLab{b: b, lan: lan, wan: wan}
}

// set replaces what the last call added: these helpers, these rules in order, and with nat a
// masquerade of both families out of wan0.
func (l *helperLab) set(t *testing.T, helpers, rules []obj, nat bool, mangles ...obj) (mangleIDs []string) {
	t.Helper()
	x := l.b.Begin()
	for _, r := range l.rows {
		x.Del(r.path, r.id)
	}
	l.rows = nil
	add := func(path string, o obj) { l.rows = append(l.rows, struct{ path, id string }{path, x.Add(path, o)}) }
	for _, h := range helpers {
		add("/firewall/helper", h)
	}
	for _, r := range rules {
		add("/firewall/rule", r)
	}
	if nat {
		add("/firewall/nat", obj{"action": "masquerade", "family": "both", "out-interface": "wan0"})
	}
	for _, m := range mangles {
		add("/firewall/mangle", m)
		mangleIDs = append(mangleIDs, l.rows[len(l.rows)-1].id)
	}
	x.apply()
	return mangleIDs
}

// boxWAN is the box's own address on the WAN, which masquerade gives.
func (l *helperLab) boxWAN(f family) string { return l.wan.gw(f) }

// ctLines reads the box's conntrack table, or its expectations with expect, through the conntrack tool.
func ctLines(n *NS, f family, what string, match ...string) []string {
	args := []string{"-L"}
	if what == "expect" {
		args = append(args, "expect")
	}
	out, _ := n.Try("conntrack", append(args, "-f", f.pick("ipv4", "ipv6"))...)
	var hits []string
lines:
	for _, line := range strings.Split(out, "\n") {
		for _, m := range match {
			if !strings.Contains(line, m) {
				continue lines
			}
		}
		if strings.TrimSpace(line) != "" {
			hits = append(hits, line)
		}
	}
	return hits
}

// capPayload captures with each packet's payload as text, for what a helper rewrote.
func capPayload(t testing.TB, n *NS, dev, filter string) (stop func() string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.pcap")
	cmd := exec.Command("ip", "netns", "exec", n.Name, "tcpdump", "--immediate-mode", "-U", "-nn", "-i", dev, "-w", file, filter)
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderr)
		once := sync.Once{}
		for sc.Scan() {
			if strings.Contains(sc.Text(), "listening on") {
				once.Do(func() { close(ready) })
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("tcpdump didn't start")
	}
	done := false
	var text string
	return func() string {
		if !done {
			done = true
			time.Sleep(200 * time.Millisecond)
			cmd.Process.Signal(os.Interrupt)
			cmd.Wait()
			out, _ := exec.Command("tcpdump", "-nn", "-A", "-r", file).CombinedOutput()
			text = string(out)
		}
		return text
	}
}

// speaker is a helper process speaking a protocol in a namespace, and what it has said.
type speaker struct {
	cmd   *exec.Cmd
	mu    sync.Mutex
	lines []string
}

// speak runs TestHelperSpeak in a namespace with this spec, and waits for its READY.
func speak(t testing.TB, n *NS, spec ...string) *speaker {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperSpeak$", "-test.v", "-test.timeout=10m")
	cmd.Env = append(os.Environ(), "FLINTWALL_SPEAK="+strings.Join(spec, "|"))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s := &speaker{cmd: cmd}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			s.mu.Lock()
			s.lines = append(s.lines, sc.Text())
			s.mu.Unlock()
		}
	}()
	if l := s.wait("READY", 15*time.Second); l == "" {
		t.Fatalf("%s didn't get ready: %v", spec[0], s.all())
	}
	return s
}

func (s *speaker) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

// wait gives the first line starting with prefix, waiting up to d for it, or "".
func (s *speaker) wait(prefix string, d time.Duration) string {
	deadline := time.Now().Add(d)
	for {
		for _, l := range s.all() {
			if strings.HasPrefix(strings.TrimSpace(l), prefix) {
				return strings.TrimSpace(l)
			}
		}
		if time.Now().After(deadline) {
			return ""
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (s *speaker) stop() { s.cmd.Process.Kill(); s.cmd.Wait() }

// TestHelperSpeak is the protocol speakers the helper tests run in namespaces. Each is enough of
// the real protocol for the kernel's helper to read what it reads, and nothing more.
//
//	FLINTWALL_SPEAK=role|args...
func TestHelperSpeak(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_SPEAK")
	a := strings.Split(spec, "|")
	var err error
	switch a[0] {
	case "listen":
		// listen|word|proto|addr|port,port...: answer each connection or datagram with word and the port
		for _, p := range strings.Split(a[4], ",") {
			listenWord(a[2], joinPortS(a[3], p), a[1]+p)
		}
		fmt.Println("READY")
		select {}
	case "ftpport":
		err = speakFTPPort(a[1], a[2], a[3], a[4] == "eprt")
	case "sip":
		err = speakSIP(a[1], a[2], a[3])
	case "irc":
		err = speakIRC(a[1], a[2], a[3])
	case "sane-server":
		err = speakSANEServer(a[1], a[2])
	case "sane":
		err = speakSANE(a[1])
	case "amanda-server":
		err = speakAmandaServer(a[1], a[2])
	case "amanda":
		err = speakAmanda(a[1])
	case "pptp-server":
		err = speakPPTPServer(a[1])
	case "pptp":
		err = speakPPTP(a[1], a[2])
	case "query":
		err = speakQuery(a[1])
	case "trap":
		err = speakTrap(a[1], a[2], a[3])
	case "trap-sink":
		err = speakTrapSink(a[1])
	default:
		err = fmt.Errorf("no role %s", a[0])
	}
	if err != nil {
		fmt.Println("ERROR", err)
		return
	}
	select {}
}

func joinPortS(addr, port string) string { return net.JoinHostPort(addr, port) }

// listenWord answers on one address and port, by TCP or UDP, with a word.
func listenWord(proto, addr, word string) {
	if proto == "tcp" {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			fmt.Println("ERROR", err)
			return
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				fmt.Fprintln(c, word)
				fmt.Println("ACCEPTED", addr, c.RemoteAddr())
				c.Close()
			}
		}()
		return
	}
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		fmt.Println("ERROR", err)
		return
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			_, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			fmt.Println("DATAGRAM", addr, from)
			c.WriteTo([]byte(word+"\n"), from)
		}
	}()
}

// speakFTPPort logs in to an FTP server and asks for an active data connection to clientAddr:port,
// then waits, holding the control connection, so the test can read the expectation and try ports.
func speakFTPPort(server, clientAddr, port string, eprt bool) error {
	c, err := net.DialTimeout("tcp", joinPortS(server, "21"), 3*time.Second)
	if err != nil {
		return err
	}
	r := bufio.NewReader(c)
	expect := func(code string) error {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, code+" ") {
				return nil
			}
			if len(l) > 3 && l[3] == ' ' {
				return fmt.Errorf("wanted %s, got %q", code, l)
			}
		}
	}
	if err := expect("220"); err != nil {
		return err
	}
	fmt.Fprintf(c, "USER anonymous\r\n")
	if err := expect("230"); err != nil {
		return err
	}
	a := netip.MustParseAddr(clientAddr)
	var p int
	fmt.Sscan(port, &p)
	if eprt {
		fmt.Fprintf(c, "EPRT |%s|%s|%d|\r\n", map[bool]string{true: "1", false: "2"}[a.Is4()], a, p)
	} else {
		b := a.As4()
		fmt.Fprintf(c, "PORT %d,%d,%d,%d,%d,%d\r\n", b[0], b[1], b[2], b[3], p>>8, p&0xff)
	}
	if err := expect("200"); err != nil {
		return err
	}
	fmt.Println("READY")
	select {}
}

// speakSIP sends an INVITE whose SDP offers media on clientAddr:rtp, from port 5060, and waits.
func speakSIP(server, clientAddr, rtp string) error {
	a := netip.MustParseAddr(clientAddr)
	ip, sv := "IP4", server
	if a.Is6() {
		ip, sv = "IP6", "["+server+"]"
	}
	host := clientAddr
	if a.Is6() {
		host = "[" + clientAddr + "]"
	}
	sdp := fmt.Sprintf("v=0\r\no=- 1 1 IN %s %s\r\ns=-\r\nc=IN %s %s\r\nt=0 0\r\nm=audio %s RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n", ip, clientAddr, ip, clientAddr, rtp)
	msg := fmt.Sprintf("INVITE sip:bob@%s SIP/2.0\r\nVia: SIP/2.0/UDP %s:5060;branch=z9hG4bK776asdhds\r\nMax-Forwards: 70\r\nTo: <sip:bob@%s>\r\nFrom: <sip:alice@%s>;tag=1928301774\r\n"+
		"Call-ID: a84b4c76e66710@%s\r\nCSeq: 314159 INVITE\r\nContact: <sip:alice@%s:5060>\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s",
		sv, host, sv, host, host, host, len(sdp), sdp)
	c, err := net.ListenPacket("udp", joinPortS(clientAddr, "5060"))
	if err != nil {
		return err
	}
	if _, err := c.WriteTo([]byte(msg), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(server), 5060))); err != nil {
		return err
	}
	fmt.Println("READY")
	select {}
}

// speakIRC offers a DCC SEND on clientAddr:port to an IRC server, and waits.
func speakIRC(server, clientAddr, port string) error {
	c, err := net.DialTimeout("tcp", joinPortS(server, "6667"), 3*time.Second)
	if err != nil {
		return err
	}
	time.Sleep(200 * time.Millisecond)
	ip := binary.BigEndian.Uint32(netip.MustParseAddr(clientAddr).AsSlice())
	fmt.Fprintf(c, "PRIVMSG bob :\x01DCC SEND file.txt %d %s 1000\x01\r\n", ip, port)
	fmt.Println("READY")
	select {}
}

// speakSANEServer answers SANE_NET_START with a data port, on 6566.
func speakSANEServer(addr, dataPort string) error {
	l, err := net.Listen("tcp", joinPortS(addr, "6566"))
	if err != nil {
		return err
	}
	var p uint16
	fmt.Sscan(dataPort, &p)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 8)
				if _, err := ioReadFull(c, buf); err != nil {
					return
				}
				reply := make([]byte, 8)
				binary.BigEndian.PutUint16(reply[6:], p)
				c.Write(reply)
			}()
		}
	}()
	fmt.Println("READY")
	select {}
}

func ioReadFull(c net.Conn, buf []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n := 0
	for n < len(buf) {
		m, err := c.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// speakSANE sends SANE_NET_START and reads the answer, then waits.
func speakSANE(server string) error {
	c, err := net.DialTimeout("tcp", joinPortS(server, "6566"), 3*time.Second)
	if err != nil {
		return err
	}
	req := make([]byte, 8)
	binary.BigEndian.PutUint32(req, 7) // SANE_NET_START
	c.Write(req)
	reply := make([]byte, 8)
	if _, err := ioReadFull(c, reply); err != nil {
		return err
	}
	fmt.Println("READY port", binary.BigEndian.Uint16(reply[6:]))
	select {}
}

// speakAmandaServer answers on UDP 10080 with a CONNECT naming its data ports.
func speakAmandaServer(addr, dataPort string) error {
	c, err := net.ListenPacket("udp", joinPortS(addr, "10080"))
	if err != nil {
		return err
	}
	var p int
	fmt.Sscan(dataPort, &p)
	go func() {
		buf := make([]byte, 1500)
		for {
			_, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			c.WriteTo([]byte(fmt.Sprintf("Amanda 2.6 REP HANDLE 000-00000000 SEQ 1\nCONNECT DATA %d MESG %d INDEX %d\n", p, p+1, p+2)), from)
		}
	}()
	fmt.Println("READY")
	select {}
}

// speakAmanda asks an Amanda server, reads its answer, and waits.
func speakAmanda(server string) error {
	c, err := net.Dial("udp", joinPortS(server, "10080"))
	if err != nil {
		return err
	}
	c.Write([]byte("Amanda 2.6 REQ HANDLE 000-00000000 SEQ 1\nSERVICE noop\n"))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	fmt.Printf("READY %q\n", buf[:n])
	select {}
}

// PPTP control messages, RFC 2637: the header, and the four messages the kernel's helper follows.
func pptpMsg(ctrl uint16, body []byte) []byte {
	b := make([]byte, 12+len(body))
	binary.BigEndian.PutUint16(b[0:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[2:], 1) // control message
	binary.BigEndian.PutUint32(b[4:], 0x1a2b3c4d)
	binary.BigEndian.PutUint16(b[8:], ctrl)
	copy(b[12:], body)
	return b
}

// gre is an enhanced GRE packet, RFC 2637, with its key's call ID and a sequence number.
func gre(callID uint16, seq uint32) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], 0x3001) // K and S, version 1
	binary.BigEndian.PutUint16(b[2:], 0x880b)
	binary.BigEndian.PutUint16(b[6:], callID)
	binary.BigEndian.PutUint32(b[8:], seq)
	return b
}

// speakPPTPServer is the access concentrator: it confirms the control connection and the call,
// then sends GRE to the caller, keyed by the caller's call ID, until killed.
func speakPPTPServer(addr string) error {
	l, err := net.Listen("tcp", joinPortS(addr, "1723"))
	if err != nil {
		return err
	}
	raw, err := net.ListenPacket("ip4:47", addr)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				sccrq := make([]byte, 156)
				if _, err := ioReadFull(c, sccrq); err != nil {
					return
				}
				body := make([]byte, 144)
				binary.BigEndian.PutUint16(body[0:], 0x0100)
				body[2] = 1 // result: OK
				c.Write(pptpMsg(2, body))
				ocrq := make([]byte, 168)
				if _, err := ioReadFull(c, ocrq); err != nil {
					return
				}
				peer := binary.BigEndian.Uint16(ocrq[12:])
				ocrp := make([]byte, 20)
				binary.BigEndian.PutUint16(ocrp[0:], 0x4242)
				binary.BigEndian.PutUint16(ocrp[2:], peer)
				ocrp[4] = 1 // result: connected
				c.Write(pptpMsg(8, ocrp))
				fmt.Println("CALL", peer, "from", c.RemoteAddr())
				to := &net.IPAddr{IP: c.RemoteAddr().(*net.TCPAddr).IP}
				for i := uint32(1); ; i++ {
					if _, err := raw.WriteTo(gre(peer, i), to); err != nil {
						fmt.Println("ERROR gre", err)
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()
		}
	}()
	fmt.Println("READY")
	select {}
}

// speakPPTP is the caller: it starts the control connection and a call with call ID 0x1234, and
// says each GRE packet that reaches it.
func speakPPTP(server, clientAddr string) error {
	raw, err := net.ListenPacket("ip4:47", clientAddr)
	if err != nil {
		return err
	}
	c, err := net.DialTimeout("tcp", joinPortS(server, "1723"), 3*time.Second)
	if err != nil {
		return err
	}
	body := make([]byte, 144)
	binary.BigEndian.PutUint16(body[0:], 0x0100)
	c.Write(pptpMsg(1, body))
	sccrp := make([]byte, 156)
	if _, err := ioReadFull(c, sccrp); err != nil {
		return err
	}
	ocrq := make([]byte, 156)
	binary.BigEndian.PutUint16(ocrq[0:], 0x1234)
	c.Write(pptpMsg(7, ocrq))
	ocrp := make([]byte, 32)
	if _, err := ioReadFull(c, ocrp); err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := raw.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= 8 {
				fmt.Println("GRE", binary.BigEndian.Uint16(buf[6:]), "from", from)
			}
		}
	}()
	fmt.Println("READY")
	select {}
}

// speakQuery sends one datagram to a broadcast address and port, as a NetBIOS or SNMP query would,
// and says what answers.
func speakQuery(to string) error {
	c, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return err
	}
	rc, _ := c.(*net.UDPConn).SyscallConn()
	rc.Control(func(fd uintptr) { setBroadcast(int(fd)) })
	dst, err := net.ResolveUDPAddr("udp4", to)
	if err != nil {
		return err
	}
	if _, err := c.WriteTo([]byte("query"), dst); err != nil {
		return err
	}
	fmt.Println("READY")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	n, from, err := c.ReadFrom(buf)
	if err != nil {
		fmt.Println("NOREPLY")
	} else {
		fmt.Println("REPLY", strings.TrimSpace(string(buf[:n])), "FROM", from)
	}
	select {}
}

// snmpTrap is a trap from agent, of the documentation enterprise 1.3.6.1.4.1.32473. An SNMPv1 trap
// carries the agent's address in its own field. An SNMPv2c trap carries it here as an IpAddress
// value, of 1.3.6.1.4.1.32473.1.
func snmpTrap(agent netip.Addr, v2 bool) []byte {
	a := agent.As4()
	var pdu []byte
	version := byte(0)
	if v2 {
		version = 1
		vb := []byte{0x30, 0x11, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01, 0x40, 0x04, a[0], a[1], a[2], a[3]}
		body := append([]byte{0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, byte(len(vb))}, vb...)
		pdu = append([]byte{0xa7, byte(len(body))}, body...)
	} else {
		body := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x40, 0x04, a[0], a[1], a[2], a[3],
			0x02, 0x01, 0x06, 0x02, 0x01, 0x00, 0x43, 0x01, 0x00, 0x30, 0x00}
		pdu = append([]byte{0xa4, byte(len(body))}, body...)
	}
	msg := append([]byte{0x02, 0x01, version, 0x04, 0x06}, "public"...)
	msg = append(msg, pdu...)
	return append([]byte{0x30, byte(len(msg))}, msg...)
}

// speakTrap sends traps of version v1 or v2c to a manager's port 162 every 200ms.
func speakTrap(manager, agent, version string) error {
	c, err := net.Dial("udp4", joinPortS(manager, "162"))
	if err != nil {
		return err
	}
	fmt.Println("READY")
	for {
		c.Write(snmpTrap(netip.MustParseAddr(agent), version == "v2c"))
		time.Sleep(200 * time.Millisecond)
	}
}

// speakTrapSink is the manager: it says the agent address inside each trap it gets.
func speakTrapSink(addr string) error {
	c, err := net.ListenPacket("udp4", joinPortS(addr, "162"))
	if err != nil {
		return err
	}
	fmt.Println("READY")
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		for i := 0; i+6 <= n; i++ {
			if buf[i] == 0x40 && buf[i+1] == 0x04 {
				fmt.Println("AGENT", netip.AddrFrom4([4]byte(buf[i+2:i+6])), "FROM", from)
				break
			}
		}
	}
}

// ftpServer runs vsftpd in a namespace on both families, with a file holding a token.
func ftpServer(t *testing.T, n *NS) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	os.MkdirAll(root, 0o755)
	os.Chmod(dir, 0o755)
	os.WriteFile(filepath.Join(root, "f.txt"), []byte("token-ftp\n"), 0o644)
	conf := filepath.Join(dir, "vsftpd.conf")
	os.WriteFile(conf, []byte("listen=NO\nlisten_ipv6=YES\nbackground=NO\nanonymous_enable=YES\nlocal_enable=NO\nwrite_enable=NO\n"+
		"anon_root="+root+"\nno_anon_password=YES\npasv_enable=YES\nport_enable=YES\nconnect_from_port_20=NO\nseccomp_sandbox=NO\n"+
		"secure_chroot_dir=/var/empty\nxferlog_enable=NO\npasv_min_port=40000\npasv_max_port=40100\n"), 0o644)
	cmd := exec.Command("ip", "netns", "exec", n.Name, "vsftpd", conf)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 50; i++ {
		if out, _ := n.Try("ss", "-ltn", "sport = :21"); strings.Contains(out, ":21") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("vsftpd didn't start")
}

// curlFTP fetches the token over FTP with curl, a real client, in one of its modes.
func curlFTP(n *NS, f family, server string, args ...string) string {
	url := "ftp://" + f.pick(server, "["+server+"]") + "/f.txt"
	out, _ := n.Try("curl", append([]string{"-s", "-g", "-m", "6"}, append(args, url)...)...)
	return strings.TrimSpace(out)
}

// tftpServer runs in.tftpd, tftp-hpa's server, on both families, with a file holding a token.
func tftpServer(t *testing.T, n *NS) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "t.txt"), []byte("token-tftp\n"), 0o644)
	for _, a := range []string{"-4 -a 0.0.0.0:69", "-6 -a [::]:69"} {
		args := append([]string{"netns", "exec", n.Name, "in.tftpd", "-l", "-s", dir}, strings.Fields(a)...)
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("in.tftpd: %v %s", err, out)
		}
	}
	t.Cleanup(func() { n.Try("pkill", "-f", "in.tftpd -l -s "+dir) })
}

// tftpGet fetches the token with curl's TFTP client, giving up after 4 seconds. tftp-hpa 5.2-r7's own
// client segfaults on every timeout, measured, so it can't be the control's client.
func tftpGet(t *testing.T, n *NS, f family, server string) string {
	out, _ := n.Try("curl", "-s", "-g", "-m", "4", "tftp://"+f.pick(server, "["+server+"]")+"/t.txt")
	return strings.TrimSpace(out)
}

var portCmdRE = regexp.MustCompile(`(PORT|EPRT) ([^\r\n]+)`)

// TestHelperFTPAndTFTP is T-HELPER-1, on IPv4 and IPv6, with real clients and servers: curl and
// vsftpd, tftp-hpa's client and server. Each transfer works with helper= on the LAN's rule and fails
// without it, the control, routed and through masquerade on both families. conntrack says helper=ftp
// or helper=tftp on the control connection. Through NAT the PORT or EPRT the server sees names the
// box's WAN address, against the client's own without the helper. An expectation from a PORT is in
// conntrack's list, the port it names gets in from the server, and the next port doesn't.
func TestHelperFTPAndTFTP(t *testing.T) {
	l := newHelperLab(t)
	ftpServer(t, l.wan.ns)
	tftpServer(t, l.wan.ns)
	// NAT's halves out, so the product has to load them: nft never does, and a run before may have.
	for _, m := range []string{"nf_nat_ftp", "nf_nat_tftp"} {
		if exec.Command("modprobe", "-r", m).Run() != nil {
			t.Logf("%s is in use and stays loaded, so this run can't show the box loads it", m)
		}
	}
	ftp := obj{"name": "ftp", "type": "ftp"}
	tftp := obj{"name": "tftp", "type": "tftp"}
	rules := func(withHelper bool) []obj {
		r1 := obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"21"}, "name": "ftp-out"}
		r2 := obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"69"}, "name": "tftp-out"}
		if withHelper {
			r1["helper"], r2["helper"] = "ftp", "tftp"
		}
		return []obj{r1, r2}
	}
	for _, nat := range []bool{false, true} {
		for _, f := range fams {
			name := f.name + map[bool]string{false: "/routed", true: "/masquerade"}[nat]
			t.Run(name, func(t *testing.T) {
				srv := l.wan.addr(f)
				modes := [][]string{{}, {"-P", "-"}}
				if f.v == 4 {
					modes = append(modes, []string{"--disable-epsv"}, []string{"-P", "-", "--disable-eprt"})
				}
				// The control: the same rules with no helper.
				l.set(t, []obj{ftp, tftp}, rules(false), nat)
				for _, m := range modes {
					if got := curlFTP(l.lan.ns, f, srv, m...); got == "token-ftp" {
						t.Errorf("FTP %v got through with no helper on the rule", m)
					}
				}
				if got := tftpGet(t, l.lan.ns, f, srv); got == "token-tftp" {
					t.Error("TFTP got its answer with no helper on the rule")
				}
				if nat {
					stop := capPayload(t, l.wan.ns, "e0", "tcp port 21")
					curlFTP(l.lan.ns, f, srv, "-P", "-")
					if m := portCmdRE.FindStringSubmatch(stop()); m == nil || cmdAddr(m) != netip.MustParseAddr(l.lan.addr(f)) {
						t.Errorf("with no helper the server should see the LAN's own address in the active command, saw %q", m)
					}
				}
				// With the helper on each rule.
				// connection-type, A-250: a mangle row counts what an ftp helper let in, and one for h323, the
				// near miss, counts nothing.
				ct := l.set(t, []obj{ftp, tftp}, rules(true), nat,
					obj{"chain": "forward", "action": "change-dscp", "new-dscp": "10", "connection-type": []string{"ftp"}},
					obj{"chain": "forward", "action": "change-dscp", "new-dscp": "12", "connection-type": []string{"h323"}})
				for _, m := range modes {
					if got := curlFTP(l.lan.ns, f, srv, m...); got != "token-ftp" {
						t.Errorf("FTP %v with the helper: got %q", m, got)
					}
				}
				if n, other := nftCounter(t, l.b.NS, "c_"+ct[0]), nftCounter(t, l.b.NS, "c_"+ct[1]); n == 0 || other != 0 {
					t.Errorf("connection-type=ftp counted %d of the data packets, and connection-type=h323 %d", n, other)
				}
				if len(ctLines(l.b.NS, f, "", "dport=21", "helper=ftp")) == 0 {
					t.Errorf("conntrack has no FTP control connection with helper=ftp:\n%s", strings.Join(ctLines(l.b.NS, f, "", "dport=21"), "\n"))
				}
				// The connection view says the same, and which connections the helper let in.
				uses, child := 0, 0
				for _, r := range l.b.Rows("/rest/firewall/connection?src-address=" + l.lan.addr(f)) {
					if r["uses-helper"] == "ftp" && r["dst-port"] == float64(21) && strings.Contains(fmt.Sprint(r["flags"]), "T") {
						uses++
					}
					if r["connection-type"] == "ftp" && r["expected"] == true {
						child++
					}
				}
				if uses == 0 || child == 0 {
					t.Errorf("/firewall/connection: %d control connections with uses-helper=ftp, %d data connections with connection-type=ftp", uses, child)
				}
				if got := tftpGet(t, l.lan.ns, f, srv); got != "token-tftp" {
					t.Errorf("TFTP with the helper: got %q", got)
				}
				if len(ctLines(l.b.NS, f, "", "dport=69", "helper=tftp")) == 0 {
					t.Errorf("conntrack has no TFTP connection with helper=tftp:\n%s", strings.Join(ctLines(l.b.NS, f, "", "dport=69"), "\n"))
				}
				if nat {
					stop := capPayload(t, l.wan.ns, "e0", "tcp port 21")
					if got := curlFTP(l.lan.ns, f, srv, "-P", "-"); got != "token-ftp" {
						t.Errorf("active FTP through NAT: got %q", got)
					}
					text := stop()
					m := portCmdRE.FindStringSubmatch(text)
					if m == nil || cmdAddr(m) != netip.MustParseAddr(l.boxWAN(f)) {
						t.Errorf("through NAT the server should see the box's WAN address %s in the active command, saw %q", l.boxWAN(f), m)
					}
					return
				}
				// Only the port the PORT named gets in, read from conntrack's expectations.
				for _, eprt := range []bool{false, true} {
					if f.v == 6 && !eprt {
						continue
					}
					port := 41000 + map[bool]int{false: 0, true: 10}[eprt]
					lsn := speak(t, l.lan.ns, "listen", "lan", "tcp", l.lan.addr(f), fmt.Sprintf("%d,%d", port, port+1))
					ctl := speak(t, l.lan.ns, "ftpport", srv, l.lan.addr(f), fmt.Sprint(port), map[bool]string{true: "eprt", false: "port"}[eprt])
					exp := ctLines(l.b.NS, f, "expect", fmt.Sprintf("dport=%d", port), "ftp")
					if len(exp) == 0 {
						t.Errorf("eprt=%v: no expectation for port %d in conntrack:\n%s", eprt, port, strings.Join(ctLines(l.b.NS, f, "expect"), "\n"))
					}
					st := l.b.Status("/firewall/helper", "ftp")
					if !strings.Contains(fmt.Sprint(st["expectations"]), fmt.Sprint(port)) {
						t.Errorf("eprt=%v: /firewall/helper's status doesn't show the expectation: %v", eprt, st["expectations"])
					}
					wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.lan.addr(f), port+1), "a port the PORT didn't name")
					wantAnswer(t, l.wan.ns, "tcp", joinPort(l.lan.addr(f), port), fmt.Sprintf("lan%d", port), "the port the PORT named")
					ctl.stop()
					lsn.stop()
				}
			})
		}
	}
}

// cmdAddr reads the address from a PORT or EPRT the far end saw. The kernel's NAT writes an IPv6
// one in EPRT in full, as 2001:0db8:...:0001, measured, so it's compared as an address, not as text.
func cmdAddr(m []string) netip.Addr {
	if m[1] == "PORT" {
		p := strings.Split(strings.TrimSpace(m[2]), ",")
		if len(p) < 4 {
			return netip.Addr{}
		}
		a, _ := netip.ParseAddr(strings.Join(p[:4], "."))
		return a
	}
	p := strings.Split(m[2], "|")
	if len(p) < 3 {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(p[2])
	return a
}
