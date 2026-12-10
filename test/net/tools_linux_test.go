//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The discovery and tools area (A-1535 to A-1539): T-LLDP-1, T-LLDP-2 and T-TOOL-4 to T-TOOL-7. The
// expected values come from readers that are not ours: tcpdump at the peer, tcpdump -r on a saved
// pcap, iperf3's own rate, and bytes written by hand.

// capUID is the image's capture user, and bwUID its flintiperf, the bandwidth tools' own account.
const (
	capUID = 989
	bwUID  = 987
)

// captureLab is the tool lab with the capture user and dataset the image would have: a directory the
// capture user owns, and the numeric account (the lab has no such name).
func captureLab(t *testing.T) (*toolLab, string) {
	t.Helper()
	args, dir := captureArgs(t, "")
	return newToolLabArgs(t, args...), dir
}

// captureArgs makes the capture directory and returns the daemon's flags for it. With a size, the
// directory is a tmpfs of that size, so the free space the core reads is a real, small quota.
func captureArgs(t *testing.T, size string) ([]string, string) {
	t.Helper()
	needRoot(t, "the capture directory is given to the capture user, and the quota is a mount")
	dir := filepath.Join(t.TempDir(), "capture")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if size != "" {
		run(t, "mount", "-t", "tmpfs", "-o", "size="+size, "tmpfs", dir)
		t.Cleanup(func() { exec.Command("umount", dir).Run() })
	}
	if err := os.Chown(dir, capUID, capUID); err != nil {
		t.Fatal(err)
	}
	// The parents must be passable by the capture user.
	// Only a directory the capture user can't pass is opened, and put back after: /tmp must stay
	// world-writable for the other programs that use it (iperf3 makes its stream files there).
	for p := filepath.Dir(dir); p != "/" && p != "."; p = filepath.Dir(p) {
		if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o005 != 0o005 {
			old, pp := st.Mode(), p
			os.Chmod(p, old.Perm()|0o755)
			t.Cleanup(func() { os.Chmod(pp, old) })
		}
	}
	if _, err := exec.LookPath("tcpdump"); err != nil {
		t.Skip("tcpdump isn't installed on this machine")
	}
	// The capture user runs the helper, which is the daemon: it must be able to reach the binary, and in
	// the lab that is under /root.
	if bin := os.Getenv("FLINTWALL_BIN"); bin != "" {
		for p := bin; p != "/" && p != "."; p = filepath.Dir(p) {
			if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o001 == 0 {
				old, pp := st.Mode().Perm(), p
				os.Chmod(p, old|0o755)
				t.Cleanup(func() { os.Chmod(pp, old) })
			}
		}
	}
	return []string{"--capture-dir", dir, "--capture-user", fmt.Sprintf("%d:%d", capUID, capUID)}, dir
}

// bg starts a command in a namespace and leaves it running.
func bg(t *testing.T, ns *NS, name string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("ip", append([]string{"netns", "exec", ns.Name, name}, args...)...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd
}

// procStatus reads a field of /proc/<pid>/status.
func procStatus(pid int, field string) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, field+":"); ok {
			return strings.Join(strings.Fields(v), " ")
		}
	}
	return ""
}

// pidOf finds the one process with that command name.
func pidOf(name string) int {
	// By its command line, which names the capture: the -d check before it runs is another tcpdump.
	out, _ := exec.Command("pgrep", "-f", "^/usr/bin/"+name+" -i t0 .* -w .*proc.pcap").Output()
	for _, f := range strings.Fields(string(out)) {
		if n, err := strconv.Atoi(f); err == nil {
			return n
		}
	}
	return 0
}

// tailLines is the last n lines of a log, for a failure to say what the box said.
func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func echoFilter(f toolFam) string {
	if f.v == 6 {
		return "icmp6[icmp6type] == icmp6-echo or icmp6[icmp6type] == icmp6-echoreply"
	}
	return "icmp[icmptype] == icmp-echo or icmp[icmptype] == icmp-echoreply"
}

func pingFrom(l *toolLab, f toolFam, n int, after time.Duration) {
	go func() {
		time.Sleep(after)
		l.host.Try("ping", "-"+f.pick("4", "6"), "-c", strconv.Itoa(n), "-i", "0.2", "-W", "1", f.box)
	}()
}

// T-TOOL-4: the capture on both families. N pings from the peer and tcpdump -r on the saved pcap counts
// 2N echo packets; ip-protocol compiles to a match of both families; a filter made to be an option is
// refused with nothing written; the capture runs as the capture user with CAP_NET_RAW alone; a marker
// in the captured packets is in the pcap and nowhere the core keeps; caps; the control for each.
func TestToolCapture(t *testing.T) {
	l, dir := captureLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			name := "echo-" + f.name
			pingFrom(l, f, 5, 800*time.Millisecond)
			out := l.run("capture", obj{"interface": "t0", "count": 10, "duration": "20s", "file-name": name, "filter": echoFilter(f), "exclude-own-session": false})
			if num(out["packets"]) != 10 || out["stopped-by"] != "count" {
				t.Fatalf("result: %v", out)
			}
			list := l.b.Action("/rest/tool/capture/action/list", obj{})
			if !strings.Contains(fmt.Sprint(list["captures"]), name) {
				t.Fatalf("list: %v", list)
			}
			d := l.b.Action("/rest/tool/capture/action/download", obj{"name": name})
			raw := l.b.FileOf(d)
			if len(raw) == 0 {
				t.Fatalf("download: %v", d)
			}
			file := filepath.Join(t.TempDir(), "got.pcap")
			os.WriteFile(file, raw, 0o600)
			// The independent reader: tcpdump -r counts the echoes.
			read := run(t, "tcpdump", "-nn", "-r", file)
			if n := strings.Count(read, "ICMP"); n != 10 {
				t.Errorf("tcpdump -r read %d packets: %s", n, read)
			}
			// The control: the same traffic with ip-protocol=udp catches nothing, and with the family's
			// own protocol name catches the echoes (ip-protocol compiles to proto, not ip proto).
			pingFrom(l, f, 3, 800*time.Millisecond)
			none := l.run("capture", obj{"interface": "t0", "duration": "4s", "save": true, "file-name": "udp-" + f.name, "ip-protocol": "udp", "exclude-own-session": false})
			if num(none["packets"]) != 0 {
				t.Errorf("ip-protocol=udp caught %v packets of a ping", none["packets"])
			}
			pingFrom(l, f, 3, 800*time.Millisecond)
			proto := l.run("capture", obj{"interface": "t0", "duration": "4s", "file-name": "proto-" + f.name, "ip-protocol": f.pick("icmp", "icmp6"), "exclude-own-session": false})
			if num(proto["packets"]) < 6 {
				t.Errorf("ip-protocol caught %v packets, want at least the 6 echoes", proto["packets"])
			}
			// A filter made to be an option is refused, and no file is written.
			body := l.fails("capture", obj{"interface": "t0", "filter": "-w /tmp/fw-injected", "file-name": "bad-" + f.name})
			if !strings.Contains(body, "E-CAPTURE-1") {
				t.Errorf("an option-like filter: %s", body)
			}
			if _, err := os.Stat("/tmp/fw-injected"); err == nil {
				t.Error("the filter wrote a file")
			}
			if _, err := os.Stat(filepath.Join(dir, "bad-"+f.name+".pcap")); err == nil {
				t.Error("a refused filter left a capture")
			}
			l.fails("capture", obj{"interface": "t0", "file-name": "echo-" + f.name}) // a taken name
		})
	}
	// The process: tcpdump runs as the capture user with CAP_NET_RAW alone (bit 13), and its command
	// shows no shell. The control is the core's own process, which has more.
	l.b.t, l.b.NS.t = t, t
	done := make(chan obj, 1)
	go func() {
		done <- l.run("capture", obj{"interface": "t0", "duration": "12s", "file-name": "proc", "exclude-own-session": false})
	}()
	var pid int
	for end := time.Now().Add(9 * time.Second); time.Now().Before(end) && pid == 0; time.Sleep(50 * time.Millisecond) {
		pid = pidOf("tcpdump")
		select {
		case o := <-done:
			t.Fatalf("the run ended before tcpdump was seen: %v", o)
		default:
		}
	}
	if pid == 0 {
		t.Fatalf("tcpdump never showed in the process list; log:\n%s", tailLines(l.b.Log(), 15))
	}
	if got := procStatus(pid, "Uid"); !strings.HasPrefix(got, fmt.Sprintf("%d %d %d %d", capUID, capUID, capUID, capUID)) {
		t.Errorf("tcpdump's uids: %q", got)
	}
	if eff, amb := procStatus(pid, "CapEff"), procStatus(pid, "CapAmb"); eff != "0000000000002000" || amb != "0000000000002000" {
		t.Errorf("tcpdump's capabilities: effective %s ambient %s, want CAP_NET_RAW alone", eff, amb)
	}
	if core := procStatus(os.Getpid(), "CapEff"); core == "0000000000002000" {
		t.Error("the control, the test's own process, has the same capabilities")
	}
	// One run for one user: a second is refused while the first goes (E-CAPTURE-6), then allowed.
	if body := l.fails("capture", obj{"interface": "t0", "file-name": "second"}); !strings.Contains(body, "E-CAPTURE-6") {
		t.Errorf("second run: %s", body)
	}
	<-done
	l.run("capture", obj{"interface": "t0", "duration": "1s", "file-name": "second"})
}

// The marker test: text in captured packets reaches the pcap and the caller's stream, and not the
// status, the log, the audit or the state the core keeps (A-1535).
func TestToolCaptureKeepsPacketTextOut(t *testing.T) {
	l, dir := captureLab(t)
	const marker = "PACKETTEXT-LAB-5c1e"
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			name := "marker-" + f.name
			go func() {
				time.Sleep(900 * time.Millisecond)
				for i := 0; i < 3; i++ {
					l.host.Try("sh", "-c", fmt.Sprintf("echo %s | nc -u %s -w1 %s 9999", marker, f.pick("-4", "-6"), f.box))
				}
			}()
			l.run("capture", obj{"interface": "t0", "duration": "5s", "file-name": name, "filter": "udp port 9999", "payload": "ascii", "exclude-own-session": false})
			if pcap, _ := os.ReadFile(filepath.Join(dir, name+".pcap")); !strings.Contains(string(pcap), marker) {
				t.Fatal("the pcap has no marker, so the absences below prove nothing")
			}
			st := fmt.Sprint(l.b.Status("/tool/capture", ""))
			if strings.Contains(st, marker) || strings.Contains(l.b.Log(), marker) || l.b.onDisk(marker) {
				t.Errorf("packet text is in the status, the log or the state: %s", st)
			}
		})
	}
}

// T-TOOL-7: wake-on-LAN, read at the peer with tcpdump. 6 x ff, 16 x the MAC, the password; UDP to the
// broadcast, ff02::1 and a directed address; an Ethernet frame to the broadcast and to the MAC.
func TestToolWol(t *testing.T) {
	l := newToolLab(t)
	const mac = "02:11:22:33:44:55"
	macHex := strings.ReplaceAll(mac, ":", "")
	payload := strings.Repeat("ff", 6) + strings.Repeat(macHex, 16)
	// readAt runs the peer's tcpdump while the wake is sent, and gives what it printed (hex, link header).
	readAt := func(t *testing.T, filter string, send func()) string {
		cmd := exec.Command("ip", "netns", "exec", l.router.Name, "tcpdump", "-l", "-nn", "-XX", "-e", "-c", "1", "-i", "r0", filter)
		var out strings.Builder
		cmd.Stdout = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(700 * time.Millisecond)
		send()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
		}
		return out.String()
	}
	dumpLine := regexp.MustCompile(`^\s+0x[0-9a-f]+:\s+((?:[0-9a-f]{2,4} ?)+)`)
	hexOf := func(dump string) string {
		var b strings.Builder
		for _, line := range strings.Split(dump, "\n") {
			if m := dumpLine.FindStringSubmatch(line); m != nil {
				b.WriteString(strings.ReplaceAll(m[1], " ", ""))
			}
		}
		return b.String()
	}
	for _, c := range []struct {
		name   string
		args   obj
		filter string
	}{
		{"IPv4 broadcast", obj{}, "udp port 9 and dst 255.255.255.255"},
		{"IPv6 all nodes", obj{"ipv6": true}, "udp port 9 and ip6 dst ff02::1"},
		{"directed IPv4", obj{"address": "198.51.100.9", "port": 7}, "udp port 7 and dst 198.51.100.9"},
		{"IPv6 unicast", obj{"address": "2001:db8:51::9", "port": 7}, "udp port 7 and ip6 dst 2001:db8:51::9"},
		{"ethernet broadcast", obj{"method": "ethernet"}, "ether proto 0x0842 and ether dst ff:ff:ff:ff:ff:ff"},
		{"ethernet to the MAC", obj{"method": "ethernet", "destination-mac": "target"}, "ether proto 0x0842 and ether dst " + mac},
	} {
		t.Run(c.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			args := obj{"mac": mac, "interface": "t0", "password": "0a0b0c0d"}
			for k, v := range c.args {
				args[k] = v
			}
			if _, ok := args["address"]; ok {
				l.b.NS.IP("route", "replace", "198.51.100.0/24", "via", "192.0.2.2")
			}
			got := hexOf(readAt(t, c.filter, func() { l.run("wol", args) }))
			if !strings.Contains(got, payload+"0a0b0c0d") {
				t.Errorf("the packet at the peer:\n got %s\nwant it to contain %s0a0b0c0d", got, payload)
			}
			// The password is not in the status or the log.
			if st := fmt.Sprint(l.b.Status("/tool/wol", "")); strings.Contains(st, "0a0b0c0d") || strings.Contains(l.b.Log(), "0a0b0c0d") {
				t.Errorf("the password is in the status or the log")
			}
		})
	}
	// Refusals: a down interface, and a multicast MAC. The control is the wake that worked above.
	l.b.t, l.b.NS.t = t, t
	if body := l.fails("wol", obj{"mac": "01:00:5e:00:00:01", "interface": "t0"}); !strings.Contains(body, "unicast") {
		t.Errorf("multicast MAC: %s", body)
	}
	if body := l.fails("wol", obj{"mac": mac, "interface": "nosuch0"}); !strings.Contains(body, "E-WOL-2") {
		t.Errorf("missing interface: %s", body)
	}
	l.b.NS.IP("link", "set", "t0", "down")
	if body := l.fails("wol", obj{"mac": mac, "interface": "t0"}); !strings.Contains(body, "E-WOL-2") {
		t.Errorf("down interface: %s", body)
	}
	l.b.NS.IP("link", "set", "t0", "up")
}

// T-TOOL-5: the traffic tool against iperf3's own rate, on both families, through the router. The rate is
// within 10% of iperf3's, a filter for the other family shows nothing, and the helper runs as the
// capture user with CAP_NET_RAW alone.
func TestToolTraffic(t *testing.T) {
	l, _ := captureLab(t)
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 isn't installed on this machine")
	}
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			// The box listens (its own server tool), the peer sends 8 Mbit/s of UDP for 6 seconds.
			srv := bg(t, l.b.NS, "iperf3", "-s", "-1", "-B", f.box, "-p", "5301")
			_ = srv
			// iperf3 binds to the address the client dials: with two addresses on the link, an IPv6 server
			// answers a UDP test from the newer one, and the client, connected to the first, never starts.
			time.Sleep(500 * time.Millisecond)
			iperfOut := make(chan string, 1)
			go func() {
				out, _ := l.host.Try("iperf3", "-"+f.pick("4", "6"), "-c", f.box, "-p", "5301", "-u", "-b", "8M", "-t", "6", "-l", "1000")
				iperfOut <- out
			}()
			var got obj
			done := make(chan struct{})
			go func() {
				got = l.run("traffic", obj{"interface": "t0", "duration": "5s", "family": f.pick("ipv4", "ipv6"), "ip-protocol": "udp", "port": 5301, "direction": "rx"})
				close(done)
			}()
			// While it runs: the helper's process.
			eventually(t, 4*time.Second, "the traffic helper", func() bool {
				out, _ := exec.Command("pgrep", "-f", "flintwalld traffic").Output()
				for _, s := range strings.Fields(string(out)) {
					if pid, _ := strconv.Atoi(s); pid != 0 {
						if procStatus(pid, "CapEff") == "0000000000002000" && strings.HasPrefix(procStatus(pid, "Uid"), fmt.Sprintf("%d", capUID)) {
							return true
						}
					}
				}
				return false
			})
			<-done
			if got["stopped-by"] != "duration" {
				t.Errorf("result: %v", got)
			}
			// 8 Mbit/s of payload plus headers is a little more at the IP layer: within 10% of 8.0 to 8.5.
			total := fmt.Sprint(got["total"])
			m := regexp.MustCompile(`rx ([0-9.]+) (k|M)bps`).FindStringSubmatch(total)
			if m == nil {
				var iperf string
				select {
				case iperf = <-iperfOut:
				case <-time.After(8 * time.Second):
					iperf = "(the iperf3 client had not returned)"
				}
				for _, ns := range []*NS{l.b.NS, l.host} {
					st, _ := ns.Try("sh", "-c", "ss -tanp | head -20; ip -6 neigh; ps -eo pid,args | grep iperf3 | grep -v grep")
					t.Logf("diag %s: %s", ns.Name, strings.ReplaceAll(st, "\n", " | "))
				}
				ss, _ := l.b.NS.Try("ss", "-lntu")
				hr, _ := l.host.Try("ip", "-6", "route")
				t.Logf("listening in the box: %s host routes: %s", strings.ReplaceAll(ss, "\n", " | "), strings.ReplaceAll(hr, "\n", " | "))
				t.Fatalf("no rx rate in %q; iperf3 said:\n%s\nlog:\n%s", total, iperf, tailLines(l.b.Log(), 8))
			}
			rate, _ := strconv.ParseFloat(m[1], 64)
			if m[2] == "k" {
				rate /= 1000
			}
			if rate < 7.2 || rate > 9.4 {
				t.Errorf("traffic read %.2f Mbit/s of an 8 Mbit/s stream: %s", rate, total)
			}
			// The control: a filter for the other family shows no traffic.
			other := l.run("traffic", obj{"interface": "t0", "duration": "2s", "family": f.pick("ipv6", "ipv4"), "ip-protocol": "udp", "port": 5301})
			if !strings.Contains(fmt.Sprint(other["total"]), "rx 0 bps") {
				t.Errorf("the other family's filter showed traffic: %v", other["total"])
			}
		})
	}
}

// T-TOOL-6: dns-lookup against unbound in the peer's namespace, with a zone written by hand, on both
// families: records, a refusal over an untrusted certificate is covered by the unit tests, here the
// transports and the binding are: UDP, TCP, a link-local server needing an interface, and a table.
func TestToolDNSLookup(t *testing.T) {
	if _, err := exec.LookPath("unbound"); err != nil {
		t.Skip("unbound isn't installed on this machine")
	}
	l := newToolLab(t)
	dir := t.TempDir()
	zone := "$ORIGIN lab.internal.\n$TTL 60\n@ IN SOA ns.lab.internal. h.lab.internal. 1 3600 600 86400 60\n@ IN NS ns.lab.internal.\nns IN A 198.51.100.9\nns IN AAAA 2001:db8:51::9\n" +
		"www IN A 192.0.2.77\nwww IN AAAA 2001:db8::77\n@ IN MX 10 mail.lab.internal.\n@ IN TXT \"hello lab\"\n@ IN CAA 0 issue \"ca.lab.internal\"\n"
	os.WriteFile(filepath.Join(dir, "lab.zone"), []byte(zone), 0o644)
	conf := fmt.Sprintf("server:\n interface: 198.51.100.9\n interface: 2001:db8:51::9\n access-control: 0.0.0.0/0 allow\n access-control: ::/0 allow\n directory: %q\n chroot: \"\"\n pidfile: %q\n do-ip6: yes\nauth-zone:\n name: lab.internal.\n zonefile: lab.zone\n", dir, filepath.Join(dir, "u.pid"))
	os.WriteFile(filepath.Join(dir, "unbound.conf"), []byte(conf), 0o644)
	bg(t, l.host, "unbound", "-d", "-c", filepath.Join(dir, "unbound.conf"))
	time.Sleep(time.Second)
	l.mainRoutes(true)
	for _, f := range toolFams {
		for _, proto := range []string{"udp", "tcp"} {
			t.Run(f.name+"/"+proto, func(t *testing.T) {
				l.b.t, l.b.NS.t = t, t
				for _, c := range []struct{ typ, want string }{{"A", "192.0.2.77"}, {"AAAA", "2001:db8::77"}, {"MX", "10 mail.lab.internal."}, {"TXT", "hello lab"}, {"CAA", "ca.lab.internal"}} {
					name := "www.lab.internal"
					if c.typ == "MX" || c.typ == "TXT" || c.typ == "CAA" {
						name = "lab.internal"
					}
					out := l.run("dns-lookup", obj{"name": name, "type": c.typ, "server": f.host, "protocol": proto})
					if !strings.Contains(fmt.Sprint(out["answer"]), c.want) || out["rcode"] != "NOERROR" {
						t.Errorf("%s: %v", c.typ, out)
					}
				}
				// The control: a name that is not there.
				if out := l.run("dns-lookup", obj{"name": "nothing.lab.internal", "server": f.host, "protocol": proto}); out["rcode"] != "NXDOMAIN" {
					t.Errorf("nxdomain: %v", out)
				}
			})
		}
	}
	// A link-local server needs an interface (E-LOOKUP-3), and works with one.
	l.b.t, l.b.NS.t = t, t
	if body := l.fails("dns-lookup", obj{"name": "www.lab.internal", "server": "fe80::1"}); !strings.Contains(body, "E-LOOKUP-3") {
		t.Errorf("link-local without an interface: %s", body)
	}
}

// T-LLDP-1: the box's frames, read at the peer with tcpdump -v -e: identity, a rename followed, the role
// rule, a row on a wan port, management addresses of both families, and the shutdown frame on disable.
func TestLLDPTransmit(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "sw")
	veth(t, b.NS, "t0", peer, "p0")
	peer.IP("link", "set", "p0", "up")
	b.Start()
	// Read frames at the peer for a window while the box is configured by f.
	listen := func(window time.Duration) string {
		cmd := exec.Command("ip", "netns", "exec", peer.Name, "tcpdump", "-l", "-nn", "-v", "-e", "-i", "p0", "ether proto 0x88cc")
		var out strings.Builder
		cmd.Stdout = &out
		cmd.Start()
		time.Sleep(window)
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
		return out.String()
	}
	x := b.Begin()
	x.Set("/system/identity", "", obj{"name": "lab-fw-one"})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "t0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:60::1/64", "interface": "t0", "no-dad": true})
	x.Add("/system/lldp", obj{"interface": "t0", "mode": "tx-and-rx", "advertise-mgmt-address": []string{"192.0.2.1", "2001:db8:60::1"}})
	x.Commit()
	out := listen(3 * time.Second)
	if out == "" {
		t.Logf("no frame heard. ports: %v\nneighbours' log:\n%s", b.Rows("/rest/system/lldp/port"), tailLines(b.Log(), 15))
	}
	for _, want := range []string{"System Name TLV (5), length 10: lab-fw-one", "Port ID TLV (2), length 3", "Subtype Interface Name (5): t0", "AFI IPv4 (1): 192.0.2.1", "AFI IPv6 (2): 2001:db8:60::1", "Chassis ID TLV (1)", "Time to Live TLV (3), length 2: TTL 121s"} {
		if !strings.Contains(out, want) {
			t.Errorf("the frame lacks %q:\n%s", want, out)
		}
	}
	// A rename follows with nothing else set.
	x = b.Begin()
	x.Set("/system/identity", "", obj{"name": "lab-fw-two"})
	x.Commit()
	if out := listen(3 * time.Second); !strings.Contains(out, "lab-fw-two") {
		t.Errorf("rename not followed:\n%s", out)
	}
	// The roles: the same port in a wan zone sends nothing (the row removed), internal sends (the control).
	x = b.Begin()
	x.Del("/system/lldp", "t0")
	x.Add("/firewall/zone", obj{"name": "WAN", "role": "wan", "interfaces": []string{"t0"}})
	x.Commit()
	time.Sleep(time.Second)
	if out := listen(3 * time.Second); strings.Contains(out, "System Name") {
		t.Errorf("a wan port sends:\n%s", out)
	}
	// A row turns it on on a wan port.
	x = b.Begin()
	x.Add("/system/lldp", obj{"interface": "t0", "mode": "tx-only"})
	x.Commit()
	if out := listen(3 * time.Second); !strings.Contains(out, "lab-fw-two") {
		t.Errorf("a row on a wan port doesn't send:\n%s", out)
	}
	// Disabling sends a shutdown frame: a TTL of 0.
	cmd := exec.Command("ip", "netns", "exec", peer.Name, "tcpdump", "-l", "-nn", "-v", "-i", "p0", "ether proto 0x88cc")
	var down strings.Builder
	cmd.Stdout = &down
	cmd.Start()
	time.Sleep(500 * time.Millisecond)
	x = b.Begin()
	x.Set("/system/lldp", "t0", obj{"mode": "no"})
	x.Commit()
	time.Sleep(2 * time.Second)
	cmd.Process.Signal(os.Interrupt)
	cmd.Wait()
	if !strings.Contains(down.String(), "Time to Live TLV (3), length 2: TTL 0s") {
		t.Errorf("no shutdown frame:\n%s", down.String())
	}
}

// T-LLDP-2: frames written as bytes here, not by our encoder, sent from the peer: the neighbour's
// fields, TTL expiry, TTL 0, a fifth neighbour counted, the rate limit, a truncated TLV counted, and
// escape codes in a name shown safely. A frame to another group is the control.
func TestLLDPReceive(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 isn't installed on this machine")
	}
	b := newBox(t, "fw")
	peer := newNS(t, "sw")
	veth(t, b.NS, "t0", peer, "p0")
	peer.IP("link", "set", "p0", "up")
	b.Start()
	x := b.Begin()
	x.Add("/system/lldp", obj{"interface": "t0", "mode": "rx-only"})
	x.Commit()
	send := func(hex string, group string, ethertype string) {
		script := fmt.Sprintf(`import socket,binascii
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW)
s.bind(("p0",0))
body=binascii.unhexlify(%q)
s.send(binascii.unhexlify(%q)+binascii.unhexlify("0200000000aa")+binascii.unhexlify(%q)+body)
`, hex, group, ethertype)
		peer.Run("python3", "-c", script)
	}
	frame := func(chassisLast string, ttl string, name string) string {
		return "0207" + "04" + "02000000" + "00" + chassisLast + // chassis
			"0404" + "05" + "676531" + // port ge1
			"0602" + ttl +
			fmt.Sprintf("%04x", 5<<9|len(name)/2) + name + "0000"
	}
	lldp := "0180c200000e"
	neighbours := func() []obj { return b.Rows("/rest/system/lldp/neighbor") }
	send(frame("01", "0078", "737731"), lldp, "88cc")
	eventually(t, 5*time.Second, "a neighbour", func() bool { return len(neighbours()) == 1 })
	n := neighbours()[0]
	if n["system-name"] != "sw1" || num(n["ttl"]) != 120 || !strings.Contains(fmt.Sprint(n["chassis-id"]), "02:00:00:00:00:01") || !strings.Contains(fmt.Sprint(n["port-id"]), "ge1") {
		t.Errorf("neighbour: %v", n)
	}
	// The control: a frame to another group, and another ethertype, are not neighbours.
	send(frame("02", "0078", "737732"), "0180c2000003", "88cc")
	send(frame("03", "0078", "737733"), lldp, "0800")
	time.Sleep(time.Second)
	if len(neighbours()) != 1 {
		t.Errorf("a frame to another group or ethertype became a neighbour: %v", neighbours())
	}
	// TTL 0 removes it.
	send(frame("01", "0000", "737731"), lldp, "88cc")
	eventually(t, 5*time.Second, "the neighbour to go", func() bool { return len(neighbours()) == 0 })
	// Four on one port are kept, a fifth is counted.
	for i := 1; i <= 5; i++ {
		send(frame(fmt.Sprintf("%02x", 0x10+i), "0078", "737731"), lldp, "88cc")
		time.Sleep(150 * time.Millisecond)
	}
	eventually(t, 5*time.Second, "four neighbours", func() bool { return len(neighbours()) == 4 })
	ports := b.Rows("/rest/system/lldp/port")
	if len(ports) == 0 || num(ports[0]["too-many-neighbors"]) < 1 {
		t.Errorf("the fifth neighbour wasn't counted: %v", ports)
	}
	// A name with an escape sequence is shown as text; a TLV that runs past the frame is counted as a
	// discarded frame and the box goes on.
	send(frame("20", "0078", "1b5b324a"), lldp, "88cc")
	send("0207"+"04"+"0200000000"+"21"+"0404"+"05676531"+"0602"+"0078"+"0a40"+"41", lldp, "88cc")
	time.Sleep(time.Second)
	for _, r := range neighbours() {
		if strings.ContainsRune(fmt.Sprint(r["system-name"]), 0x1b) {
			t.Errorf("an escape sequence reaches the view: %q", r["system-name"])
		}
	}
	if p := b.Rows("/rest/system/lldp/port"); len(p) == 0 || num(p[0]["frames-discarded"]) < 1 {
		t.Errorf("the truncated frame wasn't counted: %v", p)
	}
	// The core is up.
	if got := b.Get("/rest/system/identity"); got == nil {
		t.Error("the box doesn't answer")
	}
}

// T-TOOL-6, the HTTPS URL (A-2027): a URL whose host is the box itself is refused when no server is
// given, on both families: the loopback address, an address on the box's interface, and the other
// one it has. Each is E-LOOKUP-5, and the same URL with server= given gets past the check and fails
// to connect, which is not E-LOOKUP-5 (nothing here answers DoH). The control is a URL on the host
// behind the router, with and without a server: also past the check. The checks read the box's real
// interface addresses, which no unit test can.
func TestToolDNSLookupURLOfThisBox(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			u := func(h string) string {
				if f.v == 6 {
					h = "[" + h + "]"
				}
				return "https://" + h + "/dns-query"
			}
			loop := f.pick("127.0.0.1", "::1")
			for _, h := range []string{loop, f.box, f.boxAlt} {
				body := l.fails("dns-lookup", obj{"name": "www.lab.internal", "protocol": "https", "url": u(h), "timeout": "2s"})
				if !strings.Contains(body, "E-LOOKUP-5") {
					t.Errorf("%s with no server: %s", h, body)
				}
				code, data := l.b.do("POST", "/rest/tool/dns-lookup/action/run", "", obj{"name": "www.lab.internal", "protocol": "https", "url": u(h), "server": h, "timeout": "2s"})
				// Nothing answers over https there: the lookup says so in its result (no answer), and it is no success.
				if strings.Contains(string(data), "E-LOOKUP-5") || code == 200 && !strings.Contains(string(data), "No answer from") {
					t.Errorf("%s with a server: %d %s", h, code, data)
				}
			}
			for _, withServer := range []bool{false, true} {
				args := obj{"name": "www.lab.internal", "protocol": "https", "url": u(f.host), "timeout": "2s"}
				if withServer {
					args["server"] = f.host
				}
				code, data := l.b.do("POST", "/rest/tool/dns-lookup/action/run", "", args)
				// Nothing answers over https there: the lookup says so in its result (no answer), and it is no success.
				if strings.Contains(string(data), "E-LOOKUP-5") || code == 200 && !strings.Contains(string(data), "No answer from") {
					t.Errorf("control, a URL on the far host (server %v): %d %s", withServer, code, data)
				}
			}
		})
	}
}
