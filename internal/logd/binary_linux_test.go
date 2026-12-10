//go:build linux

package logd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

// These run flintwall-logd, the Rust binary (rust/logd, A-801), and talk to it with this package's
// client, so they hold the two sides of the protocol to each other as well as logd to its catalogue.
// LOGD_BINARY names the built binary: test/lab/run-logd-tests.sh builds it and runs these on a lab
// VM, as root, where the ones that need root (NFLOG in a network namespace of their own, /dev/kmsg,
// the privilege split) run too. Without LOGD_BINARY each skips.

func logdBinary(t *testing.T) string {
	t.Helper()
	b := os.Getenv("LOGD_BINARY")
	if b == "" {
		t.Skip("lab tier: needs LOGD_BINARY, the built flintwall-logd from rust/logd (test/lab/run-logd-tests.sh builds it)")
	}
	return b
}

func needRoot(t *testing.T) {
	t.Helper()
	testenv.NeedRoot(t, "root is needed")
}

// proc is a running logd, in one process (-user=), with its sockets and directories in a temporary
// directory of the test's.
type proc struct {
	t                      *testing.T
	bin, dir, sock, devlog string
	state, logs            string
	extra                  []string
	cmd                    *exec.Cmd
	out                    *lockedBuf
}

func newProc(t *testing.T, extra ...string) *proc {
	t.Helper()
	bin := logdBinary(t)
	// Somewhere another user can reach, for the tests that drop to one: a test's TempDir may not be.
	dir, err := os.MkdirTemp("", "logd-test-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := &proc{t: t, bin: bin, dir: dir, sock: filepath.Join(dir, "logd.sock"), devlog: filepath.Join(dir, "log"),
		state: filepath.Join(dir, "state"), logs: filepath.Join(dir, "var"), extra: extra}
	t.Cleanup(p.stop)
	return p
}

func (p *proc) start() {
	p.t.Helper()
	os.Remove(p.sock)
	args := []string{"-user=", "-core-uid", strconv.Itoa(os.Getuid()), "-state-dir", p.state, "-log-dir", p.logs, "-socket", p.sock,
		"-dev-log", p.devlog, "-kmsg="}
	args = append(args, p.extra...)
	p.cmd = exec.Command(p.bin, args...)
	p.out = &lockedBuf{}
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	waitFor(p.t, "logd's socket", 5*time.Second, func() bool { _, err := os.Stat(p.sock); return err == nil })
}

// stop is a clean stop, SIGTERM; kill is a crash.
func (p *proc) stop() {
	if p.cmd != nil && p.cmd.ProcessState == nil {
		p.cmd.Process.Signal(syscall.SIGTERM)
		p.cmd.Wait()
		p.t.Logf("logd said:\n%s", p.out)
	}
}

func (p *proc) kill() {
	p.cmd.Process.Signal(syscall.SIGKILL)
	p.cmd.Wait()
}

func (p *proc) client() *Client {
	c := NewClient(p.sock)
	p.t.Cleanup(c.Close)
	return c
}

func (p *proc) status() Status {
	p.t.Helper()
	st, err := NewClient(p.sock).Status(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	return st
}

func (p *proc) action(name string) map[string]any { return p.status().Actions[name] }

func (p *proc) setConfig(cfg Config) {
	p.t.Helper()
	if _, err := p.client().SetConfig(context.Background(), cfg); err != nil {
		p.t.Fatal(err)
	}
}

func (p *proc) syslog(line string) {
	p.t.Helper()
	s, err := net.Dial("unixgram", p.devlog)
	if err != nil {
		p.t.Fatal(err)
	}
	defer s.Close()
	fmt.Fprint(s, line)
}

// remoteConfig sends everything to one collector, and to disk.
func remoteConfig(c *collector, a Action) Config {
	cfg := Config{Kernel: true, NflogGroup: -1, Revision: 7}
	a.Name, a.Target, a.Remote, a.RemotePort, a.Facility = "collector", "remote", c.host(), c.port(), 3
	if a.Protocol == "" {
		a.Protocol = "tcp"
	}
	if a.Format == "" {
		a.Format = "rfc5424"
	}
	cfg.Actions = []Action{a, {Name: "disk", Target: "disk", DiskFileName: "log"}}
	cfg.Rules = []Rule{{ID: "r1", Severity: Debug, Action: "collector", Facility: -1}, {ID: "r2", Severity: Debug, Action: "disk", Facility: -1}}
	return cfg
}

func entries(from, n int, topic string) []Entry {
	var out []Entry
	for i := from; i < from+n; i++ {
		out = append(out, Entry{Topic: topic, Severity: Info, Program: "test", Message: fmt.Sprintf("message %d", i)})
	}
	return out
}

func marker() string {
	b := make([]byte, 6)
	rand.Read(b)
	return "logd-test-" + hex.EncodeToString(b)
}

// T-LOGD-2: an outage, with a queue in memory and one on disk, to collectors on IPv4 and IPv6: what
// can't be delivered waits, then arrives in order, numbered from 1 with nothing missing.
func TestRemoteOutageQueuesThenDeliversInOrder(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		for _, spool := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/spool=%v", network, spool), func(t *testing.T) {
				c := newCollector(t, network, false)
				p := newProc(t)
				p.start()
				p.setConfig(remoteConfig(c, Action{QueueToDisk: spool}))
				cl := p.client()
				if err := cl.Submit(context.Background(), entries(1, 50, "system"), false); err != nil {
					t.Fatal(err)
				}
				c.wait(50, nil, 5*time.Second)
				c.stop()
				time.Sleep(300 * time.Millisecond)
				if err := cl.Submit(context.Background(), entries(51, 150, "system"), false); err != nil {
					t.Fatal(err)
				}
				waitFor(t, "the outage to show", 5*time.Second, func() bool { q, _ := p.action("collector")["queued"].(float64); return q == 150 })
				c.start()
				got := c.wait(200, hasText("message "), 40*time.Second)
				if len(got) < 200 {
					t.Fatalf("%d of 200 arrived after the outage: %v", len(got), p.action("collector"))
				}
				checkInOrder(t, got, 1)
			})
		}
	}
}

// A full queue drops its oldest, counts them, and says where the gap is.
func TestRemoteQueueOverflowIsACountedGap(t *testing.T) {
	c := newCollector(t, "tcp4", false)
	c.stop()
	p := newProc(t)
	p.start()
	p.setConfig(remoteConfig(c, Action{QueueSize: 10}))
	if err := p.client().Submit(context.Background(), entries(1, 25, "system"), false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the drops", 3*time.Second, func() bool { d, _ := p.action("collector")["dropped-queue-full"].(float64); return d == 15 })
	c.start()
	got := c.wait(11, nil, 40*time.Second)
	if len(got) < 11 || !strings.Contains(got[0], "dropped=15 reason=queue-full") || !strings.HasSuffix(got[1], "message 16") {
		t.Fatalf("%q", got)
	}
}

// T-LOGD-1: with the core stopped, logd runs on the config it was last given, and logs keep
// reaching disk and the collector. The control is a logd never given a config, whose defaults have
// no collector.
func TestLogsFlowWithTheCoreStopped(t *testing.T) {
	c := newCollector(t, "tcp4", false)
	p := newProc(t)
	p.start()
	p.setConfig(remoteConfig(c, Action{QueueToDisk: true}))
	p.stop()
	// Started again, and no client ever connects: lines come from /dev/log
	p.start()
	for i := 0; i < 20; i++ {
		p.syslog(fmt.Sprintf("<38>Nov 11 12:00:00 sshd[1]: core-down %d", i))
	}
	if got := c.wait(20, hasText("core-down"), 10*time.Second); len(got) != 20 {
		t.Fatalf("%d of 20 reached the collector with the core down", len(got))
	}
	p.stop()
	data, _ := os.ReadFile(filepath.Join(p.logs, "log"))
	if n := strings.Count(string(data), "core-down"); n != 20 {
		t.Fatalf("%d of 20 reached disk with the core down", n)
	}
	q := newProc(t)
	q.start()
	if st := q.status(); st.FromCore || st.Revision != 0 {
		t.Fatalf("a fresh logd claims a kept config: %+v", st)
	}
	q.syslog("<38>Nov 11 12:00:00 sshd[1]: control-line")
	time.Sleep(500 * time.Millisecond)
	if got := c.wait(1, hasText("control-line"), 0); len(got) != 0 {
		t.Fatal("the control reached the collector")
	}
}

// T-LOGD-5: logd killed mid-stream and started again loses nothing it acknowledged: every entry whose
// submit returned is on disk, and reaches the collector through a spool. The control is the same
// with a queue in memory and the collector down at the kill, which does lose acknowledged entries
// on their way to it, so the check can tell.
func TestRestartMidStreamLosesNothingAcknowledged(t *testing.T) {
	for _, spool := range []bool{true, false} {
		t.Run(fmt.Sprintf("spool=%v", spool), func(t *testing.T) {
			c := newCollector(t, "tcp4", false)
			p := newProc(t)
			p.start()
			p.setConfig(remoteConfig(c, Action{QueueToDisk: spool}))
			cl := NewClient(p.sock)
			var acked []int
			submit := func(from, n int) {
				if err := cl.Submit(context.Background(), entries(from, n, "commit"), true); err == nil {
					for i := from; i < from+n; i++ {
						acked = append(acked, i)
					}
				}
			}
			next := 1
			for ; next <= 2000; next += 50 {
				submit(next, 50)
			}
			if !spool {
				c.stop()
				time.Sleep(300 * time.Millisecond)
				for ; next <= 2500; next += 50 {
					submit(next, 50)
				}
			}
			inFlight := make(chan struct{})
			go func(from int) {
				submit(from, 50)
				close(inFlight)
			}(next)
			time.Sleep(time.Millisecond)
			p.kill()
			<-inFlight
			cl.Close()
			next += 50
			p.start()
			if !spool {
				c.start()
			}
			for ; next <= 4000; next += 50 {
				submit(next, 50)
			}
			time.Sleep(3 * time.Second)
			p.kill()
			data, _ := os.ReadFile(filepath.Join(p.logs, "log"))
			onDisk := map[string]bool{}
			for _, line := range strings.Split(string(data), "\n") {
				var e Entry
				if json.Unmarshal([]byte(line), &e) == nil {
					onDisk[e.Message] = true
				}
			}
			atCollector := map[string]bool{}
			for _, m := range c.got() {
				if i := strings.Index(m, "message "); i >= 0 {
					atCollector[strings.Fields(m[i:])[1]] = true
				}
			}
			missingDisk, missingRemote := 0, 0
			for _, i := range acked {
				if !onDisk[fmt.Sprintf("message %d", i)] {
					missingDisk++
				}
				if !atCollector[fmt.Sprint(i)] {
					missingRemote++
				}
			}
			t.Logf("spool=%v: %d acknowledged, %d missing from disk, %d missing at the collector", spool, len(acked), missingDisk, missingRemote)
			if missingDisk != 0 {
				t.Errorf("%d acknowledged entries aren't on disk", missingDisk)
			}
			if spool && missingRemote != 0 {
				t.Errorf("%d acknowledged entries didn't reach the collector", missingRemote)
			}
			if !spool && missingRemote == 0 {
				t.Error("the control lost nothing, so this can't tell")
			}
		})
	}
}

// testCA makes a CA and a server certificate for name, signed by it.
func testCA(t *testing.T, name string) (caPEM string, server tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// T-SYSLOG-1's TLS part, against Go's crypto/tls as the collector: one whose certificate doesn't
// name tls-server-name is refused, with the right name as the control, and check-certificate=no
// takes it whatever it says. TLS 1.2 and 1.3. GELF over TLS, so each frame ends with a NUL and every
// field is its own.
func TestTLSCollector(t *testing.T) {
	caPEM, cert := testCA(t, "collector.example.net")
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, tc := range []struct {
			name          string
			check, arrive bool
		}{
			{"collector.example.net", true, true},
			{"wrong.example.net", true, false},
			{"wrong.example.net", false, true},
		} {
			c := &collector{t: t, network: "tcp4", gelf: true, tlsConf: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version}}
			c.start()
			p := newProc(t)
			p.start()
			p.setConfig(remoteConfig(c, Action{Protocol: "tls", Format: "gelf", CAPEM: caPEM, TLSServerName: tc.name, CheckCertificate: tc.check}))
			p.client().Submit(context.Background(), []Entry{{Topic: "connection", Severity: Info, Message: "over tls", Fields: Fields{{"src", "2001:db8::1"}, {"id", "7"}}}}, false)
			got := c.wait(1, nil, 4*time.Second)
			st := p.action("collector")
			if tc.arrive {
				if len(got) != 1 {
					t.Fatalf("TLS %x, %s check=%v: nothing arrived: %v", version, tc.name, tc.check, st["last-error"])
				}
				var m map[string]any
				if err := json.Unmarshal([]byte(got[0]), &m); err != nil {
					t.Fatalf("not one GELF message per NUL-ended frame: %q", got[0])
				}
				if m["_src"] != "2001:db8::1" || m["_id_"] != "7" || m["_sequence"] != 1.0 || m["_topic"] != "connection" {
					t.Fatalf("%v", m)
				}
				waitFor(t, "the delivery count", 3*time.Second, func() bool { return p.action("collector")["messages-sent"] == 1.0 })
			} else {
				if len(got) != 0 {
					t.Fatalf("%s: delivered to a collector whose certificate doesn't name it", tc.name)
				}
				if e, _ := st["last-error"].(string); !strings.Contains(strings.ToLower(e), "certificate") {
					t.Fatalf("last-error doesn't say why: %q", e)
				}
			}
			p.stop()
			c.stop()
		}
	}
}

// UDP to an IPv4 and an IPv6 collector: each message one datagram, numbered, and a long one cut and
// counted rather than fragmented.
func TestUDPCollector(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		addr := "127.0.0.1:0"
		if network == "udp6" {
			addr = "[::1]:0"
		}
		pc, err := net.ListenPacket(network, addr)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		p := newProc(t)
		p.start()
		cfg := remoteConfig(&collector{addr: pc.LocalAddr().String()}, Action{Protocol: "udp", Format: "rfc5424"})
		p.setConfig(cfg)
		p.client().Submit(context.Background(), []Entry{{Topic: "system", Severity: Info, Message: "short"}, {Topic: "system", Severity: Info, Message: strings.Repeat("y", 4000)}}, false)
		buf := make([]byte, 65536)
		var sizes []int
		var got []string
		pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		for len(got) < 2 {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				break
			}
			sizes = append(sizes, n)
			got = append(got, string(buf[:n]))
		}
		if len(got) != 2 || seqOf(got[0]) != 1 || sizes[1] != 2048 {
			t.Fatalf("%s: %d datagrams, sizes %v", network, len(got), sizes)
		}
		waitFor(t, "the count", 2*time.Second, func() bool { return p.action("collector")["truncated"] == 1.0 })
		p.stop()
		pc.Close()
	}
}

// The control socket is root's alone, or with a reader group its group's too (A-430, A-522), and
// the connection log's socket its group's (A-765).
func TestSocketModes(t *testing.T) {
	p := newProc(t)
	p.start()
	st, _ := os.Stat(p.sock)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("control socket %v, want 0600", st.Mode().Perm())
	}
	p.stop()
	q := newProc(t, "-reader-gid", strconv.Itoa(os.Getgid()), "-connlog-socket", "", "-connlog-id", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()))
	q.extra[3] = filepath.Join(q.dir, "connlog.sock")
	q.start()
	if st, _ := os.Stat(q.sock); st.Mode().Perm() != 0o660 {
		t.Errorf("with a reader group, control socket %v, want 0660", st.Mode().Perm())
	}
	if st, err := os.Stat(q.extra[3]); err != nil || st.Mode().Perm() != 0o660 {
		t.Errorf("connection log's socket: %v %v", st, err)
	}
	// The helper's socket takes connection records and the line saying how many it dropped, and
	// nothing else; the control is the same uid's connection record, taken.
	cl := NewClient(q.extra[3])
	defer cl.Close()
	if err := cl.Submit(context.Background(), []Entry{{Topic: "connection", Severity: Info, Message: "connection-start"}, {Topic: "logging", Event: "dropped", Severity: Warning, Message: "logging:"}}, false); err != nil {
		t.Fatalf("a connection record was refused: %v", err)
	}
	if err := cl.Submit(context.Background(), []Entry{{Topic: "auth", Severity: Info, Message: "forged"}}, false); err == nil || !strings.Contains(err.Error(), "only connection records here") {
		t.Fatalf("an auth line from the helper's socket: %v", err)
	}
	if _, err := cl.Status(context.Background()); err == nil {
		t.Fatal("status on the helper's socket")
	}
}

// What flintwall-logd says about itself on stderr names it, and a flag it doesn't have stops it.
func TestFlagsAsGoFlagsTookThem(t *testing.T) {
	bin := logdBinary(t)
	out, err := exec.Command(bin, "-no-such-flag").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "flag provided but not defined: -no-such-flag") {
		t.Fatalf("%v %s", err, out)
	}
}
