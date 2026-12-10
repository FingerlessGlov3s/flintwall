//go:build linux

package e2e

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"golang.org/x/sys/unix"
)

// labWeb makes the M6 lab run the web service as well: flintwall-web, the terminal's own CLI, and a client that
// reaches them over both families. Set by a test before newLabIn.
var labWeb bool

// The lab check for the web-session permission fix, on the real process chain: flintwalld in a network
// namespace with its firewall, the real flintwall-web, a client namespace on both families, OpenSSH for the
// control sessions, and the CLI in the browser terminal. Expected results come from the policy each step states.
//
//   1. With a web session cookie only, a certificate key export with passphrase no, off, 0 or false is refused
//      E-PERM when the user lacks backup-secrets (deny), and works when the user has it (control).
//   2. In a browser terminal, turning web-shell on is refused, and so is /system/shell; the same two from an SSH
//      CLI session of the same user work (control).
//   3. A terminal upgrade with a wrong Origin, or none, is refused; the right Origin gets 101 (control).
//
// Each over IPv4 and IPv6 sources.
func TestR8Perm1Lab(t *testing.T) {
	labWeb = true
	t.Cleanup(func() { labWeb = false })
	l := newLabIn(t, "r8b")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", tail(l.dlog.String(), 60))
		}
	})
	for _, u := range []string{"alice", "rita", "sam"} {
		l.pw[u] = password()
	}
	allowed := "allowed-address=192.0.2.0/24,2001:db8:1::/48"
	l.rootOK(
		"/interface/ethernet add default-name=m6h",
		"/ip/address add interface=m6h address="+srv4+"/24",
		"/ip/address add interface=m6h address="+srv6+"/48",
		"/system/user/group add name=webread path-rules=/:read login-channels=web",
		"/system/user/group add name=websecrets path-rules=/:read permissions=backup-secrets login-channels=web",
		"/system/user add name=alice group=full "+allowed+" password="+l.pw["alice"],
		"/system/user add name=rita group=webread "+allowed+" password="+l.pw["rita"],
		"/system/user add name=sam group=websecrets "+allowed+" password="+l.pw["sam"],
		"/system/service/ssh set port="+m6Port,
		"/firewall/zone add name=mgmt interfaces=m6h management=ssh,web",
		"/system/certificate add name=lab source=self-signed common-name=lab.example.net",
		"/commit confirm=10m message=lab",
		"/confirm")
	l.startSSHD()
	out := l.rootOK("/system/service/web get disabled", "/system/service/web get web-shell")
	t.Logf("web service settings before: %q", strings.Fields(out))
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := l.root("/system/service/web status"); strings.Contains(st, "running") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	ok, bad := 0, 0
	check := func(name string, cond bool, detail ...any) {
		t.Helper()
		if cond {
			ok++
			t.Logf("ok   %s", name)
			return
		}
		bad++
		t.Errorf("FAIL %s: %v", name, detail)
	}
	defer func() { t.Logf("%d checks passed, %d failed", ok, bad) }()

	fams := []struct{ name, from, host string }{
		{"IPv4", cli4, srv4},
		{"IPv6", cli6, "[" + srv6 + "]"},
	}
	for _, f := range fams {
		base := "https://" + f.host
		// ---- 1: the certificate key export, over a web session cookie only.
		for _, u := range []string{"rita", "sam"} {
			ck, csrf := l.webLogin(f.from, base, u, l.pw[u])
			check(f.name+" web login of "+u, ck != "" && csrf != "", ck != "", csrf != "")
			if ck == "" {
				continue
			}
			id := l.certID(f.from, base, ck, "lab")
			check(f.name+" "+u+" sees the lab certificate row", id != "", id)
			if id == "" {
				continue
			}
			for _, pass := range []string{"no", "off", "0", "false", "x-y-z"} {
				code, body := l.restPost(f.from, base, "/rest/system/certificate/"+id+"/action/export", ck, csrf, `{"passphrase":"`+pass+`"}`)
				hasKey := strings.Contains(body, "PRIVATE KEY")
				if u == "rita" {
					check(f.name+" rita (no backup-secrets) passphrase "+pass+" refused E-PERM", code == "403" && strings.Contains(body, "E-PERM") && !hasKey, code, trunc(body, 200))
				} else {
					check(f.name+" sam (backup-secrets, control) passphrase "+pass+" exports the key", code == "200" && hasKey, code, trunc(redactKey(body), 200))
				}
			}
			// The certificate alone is open to a reader.
			code, body := l.restPost(f.from, base, "/rest/system/certificate/"+id+"/action/export", ck, csrf, `{}`)
			check(f.name+" "+u+" exports the certificate with no passphrase (control)", code == "200" && !strings.Contains(body, "PRIVATE KEY"), code, trunc(redactKey(body), 200))
		}

		// ---- 3: the terminal's Origin check, and the right Origin as the control.
		ck, _ := l.webLogin(f.from, base, "alice", l.pw["alice"])
		check(f.name+" web login of alice", ck != "")
		if ck == "" {
			continue
		}
		for _, o := range []struct{ name, origin string }{{"another origin", "https://evil.example"}, {"no Origin", ""}, {"the box's address over http", "http://" + f.host}} {
			code := l.upgrade(f.from, f.host, ck, o.origin)
			check(f.name+" terminal upgrade with "+o.name+" refused", code == 403, code)
		}
		check(f.name+" terminal upgrade with the right Origin (control)", l.upgrade(f.from, f.host, ck, base) == 101)
		check(f.name+" terminal upgrade with no cookie refused", l.upgrade(f.from, f.host, "", base) == 401, "")

		// ---- 2: web-shell and /system/shell, in the terminal and from SSH.
		l.rootOK("/system/service/web set web-shell=no", "/commit")
		check(f.name+" web-shell is off to start", strings.Contains(l.rootOK("/system/service/web get web-shell"), "no") || strings.Contains(l.rootOK("/system/service/web get web-shell"), "false"))
		tm := l.openTerminal(f.from, f.host, ck, base)
		if tm == nil {
			bad++
			continue
		}
		tm.expect(`>`, 20*time.Second)
		tm.mark()
		tm.send("/system/service/web set web-shell=yes\r")
		tm.send("/commit\r")
		got := tm.expect(`E-WEB-10|applied|Committed|committed`, 20*time.Second)
		check(f.name+" terminal: commit of web-shell=yes refused E-WEB-10", strings.Contains(got, "E-WEB-10") && !regexp.MustCompile(`(?i)\bapplied\b`).MatchString(strings.ReplaceAll(got, "not applied", "")), trunc(got, 400))
		onNow := l.rootOK("/system/service/web get web-shell")
		check(f.name+" terminal: web-shell is still off after the refused commit", strings.Contains(onNow, "no") || strings.Contains(onNow, "false"), onNow)
		tm.send("/system/service/web discard\r")
		tm.mark()
		tm.send("/system/shell\r")
		time.Sleep(3 * time.Second)
		tm.send("echo SHELLPROBE$((20+22))\r")
		time.Sleep(3 * time.Second)
		txt := tm.text()
		check(f.name+" terminal: /system/shell refused, no shell ran", !strings.Contains(txt, "SHELLPROBE42"), trunc(txt, 400))
		t.Logf("%s terminal /system/shell answered (end of output): %q", f.name, txt[max(0, len(txt)-400):])
		tm.close()

		// The control: the SSH CLI session of the same user.
		p := l.interactive("alice", f.from, l.pw["alice"])
		p.expect(`>`, 20*time.Second)
		p.mark()
		p.send("/system/service/web set web-shell=yes\r")
		p.send("/commit\r")
		time.Sleep(4 * time.Second)
		onNow = l.rootOK("/system/service/web get web-shell")
		check(f.name+" ssh (control): commit of web-shell=yes applied", strings.Contains(onNow, "yes") || strings.Contains(onNow, "true"), onNow, trunc(p.text(), 300))
		p.mark()
		p.send("/system/shell\r")
		time.Sleep(3 * time.Second)
		p.send("echo SHELLPROBE$((20+22))\r")
		p.expect(`SHELLPROBE42`, 15*time.Second)
		check(f.name+" ssh (control): /system/shell runs a shell", true)
		p.close()

		// With web-shell on, the terminal's shell gate follows the setting (control for the terminal itself).
		tm = l.openTerminal(f.from, f.host, ck, base)
		if tm != nil {
			tm.expect(`>`, 20*time.Second)
			tm.mark()
			tm.send("/system/shell\r")
			time.Sleep(3 * time.Second)
			tm.send("echo SHELLPROBE$((20+22))\r")
			time.Sleep(3 * time.Second)
			check(f.name+" terminal with web-shell on (control): /system/shell runs", strings.Contains(tm.text(), "SHELLPROBE42"), trunc(tm.text(), 300))
			tm.close()
		}
		l.rootOK("/system/service/web set web-shell=no", "/commit")
	}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// redactKey keeps a key's material out of a log.
func redactKey(s string) string {
	return regexp.MustCompile(`(?s)-----BEGIN[^"]*?-----END[^"\\]*?-----`).ReplaceAllString(s, "<key>")
}

// curl is curl in the client namespace from a source address: the status code and the body.
func (l *lab) curl(from string, args ...string) (string, string) {
	a := append([]string{"netns", "exec", "m6c", "curl", "-sk", "--max-time", "10", "--interface", from, "-o", "/dev/stdout", "-w", "\n%{http_code}"}, args...)
	out, _ := exec.Command("ip", a...).CombinedOutput()
	s := string(out)
	i := strings.LastIndex(s, "\n")
	if i < 0 {
		return "000", ""
	}
	return strings.TrimSpace(s[i+1:]), s[:i]
}

// webLogin logs in as a browser does and returns the cookie and the page's CSRF token.
func (l *lab) webLogin(from, base, name, pw string) (cookie, csrf string) {
	hdr := filepath.Join(l.work, "hdr")
	defer os.Remove(hdr)
	l.curl(from, "-D", hdr, "-H", "Sec-Fetch-Site: same-origin", "--data-urlencode", "name="+name, "--data-urlencode", "password="+pw, base+"/login")
	data, _ := os.ReadFile(hdr)
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.ToLower(ln), "set-cookie: __host-flintwall=") {
			cookie = strings.TrimSpace(strings.SplitN(ln[len("set-cookie: "):], ";", 2)[0])
		}
	}
	if cookie == "" {
		return "", ""
	}
	_, page := l.curl(from, "-H", "Cookie: "+cookie, base+"/login") // the page without script; "/" is the single-page app now, with no token in it
	if i := strings.Index(page, `name="csrf" value="`); i >= 0 {
		rest := page[i+len(`name="csrf" value="`):]
		csrf = rest[:strings.Index(rest, `"`)]
	}
	return cookie, csrf
}

func (l *lab) certID(from, base, cookie, name string) string {
	_, body := l.curl(from, "-H", "Cookie: "+cookie, "-H", "Sec-Fetch-Site: same-origin", base+"/rest/system/certificate")
	var rows []map[string]any
	if json.Unmarshal([]byte(body), &rows) != nil {
		var wrap map[string]any
		if json.Unmarshal([]byte(body), &wrap) == nil {
			for _, v := range wrap {
				if arr, ok := v.([]any); ok {
					for _, r := range arr {
						if m, ok := r.(map[string]any); ok {
							rows = append(rows, m)
						}
					}
				}
			}
		}
	}
	for _, r := range rows {
		if r["name"] == name {
			return fmt.Sprint(r["id"])
		}
	}
	return ""
}

func (l *lab) restPost(from, base, path, cookie, csrf, body string) (string, string) {
	return l.curl(from, "-X", "POST", "-H", "Cookie: "+cookie, "-H", "X-Flintwall-CSRF: "+csrf, "-H", "Sec-Fetch-Site: same-origin",
		"-H", "Content-Type: application/json", "-d", body, base+path)
}

// dialIn opens a TCP connection from inside the client namespace. The goroutine keeps its thread locked and
// never lets go, so the thread ends with it and is never reused for anything outside the namespace.
func dialIn(ns, from, addr string) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		runtime.LockOSThread()
		f, err := os.Open("/run/netns/" + ns)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		defer f.Close()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			ch <- res{nil, err}
			return
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 8 * time.Second}
		c, err := d.Dial("tcp", addr)
		ch <- res{c, err}
	}()
	r := <-ch
	return r.c, r.err
}

func (l *lab) tlsConn(from, host string) (*tls.Conn, error) {
	c, err := dialIn("m6c", from, host+":443")
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// upgrade sends the terminal's WebSocket upgrade by hand and returns the status.
func (l *lab) upgrade(from, host, cookie, origin string) int {
	cn, err := l.tlsConn(from, host)
	if err != nil {
		return -1
	}
	defer cn.Close()
	req, _ := http.NewRequest("GET", "https://"+host+"/rest/terminal?rows=24&cols=80", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if err := req.Write(cn); err != nil {
		return -2
	}
	cn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(cn), req)
	if err != nil {
		return -3
	}
	return resp.StatusCode
}

var termCodec = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) {
		f := v.(termFrame)
		return f.data, f.typ, nil
	},
	Unmarshal: func(data []byte, pt byte, v any) error {
		*(v.(*termFrame)) = termFrame{typ: pt, data: data}
		return nil
	},
}

type termFrame struct {
	typ  byte
	data []byte
}

// term is a browser terminal: the CLI's output as the page would see it, and keys sent to it.
type term struct {
	t    *testing.T
	ws   *websocket.Conn
	mu   sync.Mutex
	buf  bytes.Buffer
	done chan struct{}
}

var ansi = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\r")

func (l *lab) openTerminal(from, host, cookie, origin string) *term {
	t := l.t
	cn, err := l.tlsConn(from, host)
	if err != nil {
		t.Errorf("terminal: dial: %v", err)
		return nil
	}
	cfg := &websocket.Config{Location: mustURL("wss://" + host + "/rest/terminal?rows=24&cols=120&term=xterm"), Origin: mustURL(origin), Version: 13,
		Header: http.Header{"Cookie": {cookie}}}
	ws, err := websocket.NewClient(cfg, cn)
	if err != nil {
		t.Errorf("terminal: upgrade: %v", err)
		cn.Close()
		return nil
	}
	tm := &term{t: t, ws: ws, done: make(chan struct{})}
	go func() {
		defer close(tm.done)
		for {
			var f termFrame
			if err := termCodec.Receive(ws, &f); err != nil {
				return
			}
			if f.typ == websocket.BinaryFrame {
				tm.mu.Lock()
				tm.buf.Write(f.data)
				tm.mu.Unlock()
			}
		}
	}()
	return tm
}

func (tm *term) send(s string) { termCodec.Send(tm.ws, termFrame{typ: websocket.BinaryFrame, data: []byte(s)}) }
func (tm *term) mark() {
	tm.mu.Lock()
	tm.buf.Reset()
	tm.mu.Unlock()
}
func (tm *term) text() string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return ansi.ReplaceAllString(tm.buf.String(), "")
}
func (tm *term) close() { tm.ws.Close() }

func (tm *term) expect(re string, d time.Duration) string {
	tm.t.Helper()
	rx := regexp.MustCompile(re)
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if s := tm.text(); rx.MatchString(s) {
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	tm.t.Errorf("terminal: waited %s for %q, it printed: %q", d, re, tm.text())
	return tm.text()
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
