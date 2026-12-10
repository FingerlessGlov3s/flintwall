//go:build linux

package nettest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// And the alarm, through the whole path (A-3447, A-4162): a log rule sends "auth" lines to
// four collectors that cannot take them, on IPv4 and IPv6, with real flintwall-logd and the real core. Two
// action pairs point at a closed port (tcp) and two at a collector whose certificate does not verify (tls
// with check-certificate). A fifth action points at a collector that is listening (the positive control).
// The alarm for each of the four must not be up before logd has been away for five minutes (read at two
// minutes), must be up after (each with the reason in its detail), and the reachable collector's must never
// be. Then a collector starts on each closed port and the tcp alarms go, while the bad-certificate ones stay.
func TestR8ConfirmCollectorAlarm(t *testing.T) {
	requireLab(t)
	b := newBox(t, "r8ccol")
	_, devlog := startLogd(t, b)
	b.Start()

	// A closed port on each family: found by listening and closing.
	closed := func(network, addr string) string {
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		_, p, _ := net.SplitHostPort(l.Addr().String())
		l.Close()
		return p
	}
	cp4, cp6 := closed("tcp4", "127.0.0.1:0"), closed("tcp6", "[::1]:0")

	// A collector with a certificate no client trusts (self-signed, for another name).
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other.example.org"}, DNSNames: []string{"other.example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	type heard struct {
		mu    sync.Mutex
		lines int
	}
	serve := func(network, addr string, useTLS bool) (*heard, string) {
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		h := &heard{}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					if useTLS {
						c = tls.Server(c, cfg)
					}
					r := bufio.NewReader(c)
					for {
						n, err := r.ReadString(' ')
						if err != nil {
							return
						}
						size, _ := strconv.Atoi(strings.TrimSpace(n))
						if _, err := io.ReadFull(r, make([]byte, size)); err != nil {
							return
						}
						h.mu.Lock()
						h.lines++
						h.mu.Unlock()
					}
				}()
			}
		}()
		_, p, _ := net.SplitHostPort(l.Addr().String())
		return h, p
	}
	_, bad4 := serve("tcp4", "127.0.0.1:0", true)
	_, bad6 := serve("tcp6", "[::1]:0", true)
	good, goodPort := serve("tcp4", "127.0.0.1:0", false)

	x := b.Begin()
	x.Add(logAction, obj{"name": "closed4", "target": "remote", "remote": "127.0.0.1", "remote-port": atoi(cp4), "remote-protocol": "tcp"})
	x.Add(logAction, obj{"name": "closed6", "target": "remote", "remote": "::1", "remote-port": atoi(cp6), "remote-protocol": "tcp", "queue-to-disk": true})
	x.Add(logAction, obj{"name": "badcert4", "target": "remote", "remote": "127.0.0.1", "remote-port": atoi(bad4), "remote-protocol": "tls", "check-certificate": true, "tls-server-name": "collector.example.org"})
	x.Add(logAction, obj{"name": "badcert6", "target": "remote", "remote": "::1", "remote-port": atoi(bad6), "remote-protocol": "tls", "check-certificate": true, "tls-server-name": "collector.example.org"})
	x.Add(logAction, obj{"name": "good", "target": "remote", "remote": "127.0.0.1", "remote-port": atoi(goodPort), "remote-protocol": "tcp"})
	for _, a := range []string{"closed4", "closed6", "badcert4", "badcert6", "good"} {
		x.Add(logRule, obj{"topics": []string{"auth"}, "action": a})
	}
	x.Commit()
	send := func(m string) {
		c, err := net.Dial("unixgram", devlog)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "<38>Nov  6 12:00:00 sshd[42]: %s", m)
		c.Close()
	}
	start := time.Now()
	send("first-line")
	eventually(t, 15*time.Second, "the reachable collector hearing the line", func() bool {
		good.mu.Lock()
		defer good.mu.Unlock()
		return good.lines >= 1
	})
	alarmDetail := func(kind string) (string, bool) {
		code, data := b.do("GET", "/rest/alarm", "", nil)
		if code != 200 {
			t.Fatalf("alarm: %d %s", code, data)
		}
		s := string(data)
		i := strings.Index(s, `"`+kind+`"`)
		if i < 0 {
			return "", false
		}
		end := i + 600
		if end > len(s) {
			end = len(s)
		}
		return s[i:end], true
	}
	kinds := []string{"closed4", "closed6", "badcert4", "badcert6"}
	// Two minutes in: not yet.
	time.Sleep(2*time.Minute - time.Since(start))
	send("second-line")
	for _, k := range kinds {
		if d, ok := alarmDetail("logd-collector:" + k); ok {
			t.Errorf("after two minutes the alarm for %s is up: %s", k, d)
		}
	}
	// Past five minutes of logd's own time: every one is up, with its reason.
	for _, k := range kinds {
		k := k
		var d string
		eventually(t, 6*time.Minute, "the alarm for "+k, func() bool {
			var ok bool
			d, ok = alarmDetail("logd-collector:" + k)
			return ok
		})
		t.Logf("%s after %s: %s", k, time.Since(start).Round(time.Second), d)
		if time.Since(start) < 5*time.Minute {
			t.Errorf("the alarm for %s was up after %s, before five minutes", k, time.Since(start))
		}
		if !strings.Contains(d, "waiting") || !strings.Contains(d, k) {
			t.Errorf("the alarm for %s says: %s", k, d)
		}
		if strings.HasPrefix(k, "badcert") && !strings.Contains(strings.ToLower(d), "certificate") && !strings.Contains(strings.ToLower(d), "tls") {
			t.Errorf("the bad-certificate alarm for %s does not name the certificate: %s", k, d)
		}
		if strings.HasPrefix(k, "closed") && !strings.Contains(strings.ToLower(d), "refused") {
			t.Errorf("the closed-port alarm for %s does not say refused: %s", k, d)
		}
	}
	if d, ok := alarmDetail("logd-collector:good"); ok {
		t.Errorf("control: the reachable collector has an alarm: %s", d)
	}
	// A collector comes up on each closed port: the two tcp alarms go. The tls ones stay.
	serve("tcp4", "127.0.0.1:"+cp4, false)
	serve("tcp6", "[::1]:"+cp6, false)
	send("third-line")
	for _, k := range []string{"closed4", "closed6"} {
		k := k
		eventually(t, 3*time.Minute, "the alarm for "+k+" going once its collector is up", func() bool {
			send("again-" + k)
			_, ok := alarmDetail("logd-collector:" + k)
			return !ok
		})
	}
	for _, k := range []string{"badcert4", "badcert6"} {
		if _, ok := alarmDetail("logd-collector:" + k); !ok {
			t.Errorf("the alarm for %s went although its certificate is still wrong", k)
		}
	}
}
