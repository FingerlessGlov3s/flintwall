package web

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The whole process on loopback sockets of both families: it reads its settings and certificate,
// serves HTTPS with the Host check, redirects on its plain socket, reloads on a signal without
// restarting, reports to the core, and with no certificate serves nothing.
func TestRunServesBothFamilies(t *testing.T) {
	dir := t.TempDir()
	fc := newFakeCore()
	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l6, err6 := net.Listen("tcp6", "[::1]:0")
	r4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks := map[int]net.Listener{1: l4, 3: r4}
	specs := []ListenerSpec{{FD: 1, Addr: "127.0.0.1", Port: 1, Kind: "https"}, {FD: 3, Addr: "127.0.0.1", Port: 2, Kind: "redirect"}}
	if err6 == nil {
		socks[2] = l6
		specs = append(specs, ListenerSpec{FD: 2, Addr: "::1", Port: 1, Kind: "https"})
	}
	writeSettings := func(set Settings) {
		b, _ := json.Marshal(set)
		os.WriteFile(filepath.Join(dir, SettingsFile), b, 0o600)
	}
	writeSettings(Settings{WebEnabled: true, Hosts: []string{"fw.example.net", "127.0.0.1", "::1"}, TLSVersion: "1.2", HTTPRedirect: true, Port: 8443})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reload := make(chan struct{}, 1)
	run, err := Run(ctx, RunConfig{Listeners: specs, Open: func(s ListenerSpec) (net.Listener, error) { return socks[s.FD], nil },
		Dir: dir, Core: fc.core(), ReportEv: 50 * time.Millisecond, Reload: reload})
	if err != nil {
		t.Fatal(err)
	}
	client := func(addr string) *http.Client {
		return &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			}}}
	}
	get := func(c *http.Client, url, host string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", url, nil)
		req.Host = host
		return c.Do(req)
	}
	// No certificate yet: a handshake fails, and plain HTTP is not offered on the HTTPS socket.
	if resp, err := get(client(l4.Addr().String()), "https://fw.example.net/", "fw.example.net"); err == nil {
		resp.Body.Close()
		t.Fatal("served HTTPS with no certificate")
	}
	// Go answers a plain request on a TLS socket with a bare 400 and no content of ours.
	if resp, err := http.Get("http://" + l4.Addr().String() + "/"); err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 400 || strings.Contains(string(body), "Log in") || resp.Header.Get("Content-Security-Policy") != "" {
			t.Fatalf("plain HTTP on the HTTPS socket: %d %q", resp.StatusCode, body)
		}
	}
	// The certificate arrives and a signal reloads: the same process serves it.
	testCert(t, dir, "fw.example.net", "127.0.0.1", "::1")
	reload <- struct{}{}
	deadline := time.Now().Add(3 * time.Second)
	for run.Certs.Info() == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	addrs := []string{l4.Addr().String()}
	if err6 == nil {
		addrs = append(addrs, l6.Addr().String())
	}
	for _, a := range addrs {
		resp, err := get(client(a), "https://fw.example.net/", "fw.example.net")
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), "Log in") {
			t.Errorf("%s: %d", a, resp.StatusCode)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers missing", a)
		}
		bad, err := get(client(a), "https://evil.example/", "evil.example")
		if err != nil {
			t.Fatal(err)
		}
		bad.Body.Close()
		if bad.StatusCode != 421 {
			t.Errorf("%s: unknown host %d", a, bad.StatusCode)
		}
	}
	// The plain socket redirects to the HTTPS port in the settings.
	resp, err := http.DefaultTransport.(*http.Transport).Clone().RoundTrip(mustReq(t, "http://"+r4.Addr().String()+"/x", "fw.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 301 || resp.Header.Get("Location") != "https://fw.example.net:8443/x" {
		t.Errorf("redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// A setting changes on reload with no restart: the redirect goes away.
	writeSettings(Settings{WebEnabled: true, Hosts: []string{"fw.example.net"}, TLSVersion: "1.3", HTTPRedirect: false})
	reload <- struct{}{}
	time.Sleep(200 * time.Millisecond)
	resp, err = http.DefaultTransport.(*http.Transport).Clone().RoundTrip(mustReq(t, "http://"+r4.Addr().String()+"/x", "fw.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("redirect after it was turned off: %d", resp.StatusCode)
	}
	// Garbage settings leave the ones in force.
	os.WriteFile(filepath.Join(dir, SettingsFile), []byte("{not json"), 0o600)
	reload <- struct{}{}
	time.Sleep(200 * time.Millisecond)
	if r2, err := get(client(l4.Addr().String()), "https://fw.example.net/", "fw.example.net"); err != nil || r2.StatusCode != 200 {
		t.Errorf("after bad settings: %v", err)
	}
	// The process reports to the core: counters and the certificate in use.
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if len(fc.reports) == 0 {
		t.Fatal("no report")
	}
	last := fc.reports[len(fc.reports)-1]
	if last.Cert == nil || last.Cert.Fingerprint == "" || last.Counters["host"] < 1 {
		t.Errorf("report: %+v", last)
	}
}

func mustReq(t *testing.T, url, host string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	return req
}
