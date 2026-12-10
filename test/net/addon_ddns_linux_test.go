//go:build linux

package nettest

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestHelperDDNSServer answers dynamic DNS updates, on both families, and prints one line for each:
// who asked, which listener, the request line and the Authorization header. FLINTWALL_DDNS names the addresses.
func TestHelperDDNSServer(t *testing.T) {
	spec := os.Getenv("FLINTWALL_DDNS")
	if spec == "" {
		t.Skip("a helper, run by the addon tests")
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("REQ from=%s uri=%s auth=%q\n", r.RemoteAddr, r.RequestURI, r.Header.Get("Authorization"))
		fmt.Fprintf(w, "good %s\n", r.URL.Query().Get("myip"))
	})
	for _, a := range strings.Split(spec, ",") {
		network := "tcp4"
		if strings.HasPrefix(a, "[") {
			network = "tcp6"
		}
		l, err := net.Listen(network, a)
		if err != nil {
			t.Fatal(a, err)
		}
		go http.Serve(l, h)
	}
	fmt.Println("READY")
	select {}
}

// ddnsServer starts the update server in a namespace and collects what it was asked.
type ddnsServer struct {
	mu   sync.Mutex
	reqs []string
}

func (s *ddnsServer) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

func startDDNSServer(t *testing.T, ns *NS, addrs ...string) *ddnsServer {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", ns.Name, self, "-test.run=^TestHelperDDNSServer$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_DDNS="+strings.Join(addrs, ","))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	s := &ddnsServer{}
	ready := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			ln := sc.Text()
			if strings.Contains(ln, "READY") {
				ready <- true
			}
			if strings.HasPrefix(ln, "REQ ") {
				s.mu.Lock()
				s.reqs = append(s.reqs, ln)
				s.mu.Unlock()
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		t.Fatal("the update server didn't start")
	}
	return s
}

// TestAddonDDNS runs the shipped dynamic DNS addon through the core: a record for each family sends
// its update to a server in the WAN peer, over IPv4 and over IPv6, with the address it was told to use
// and the credentials it was given. A provider whose URL carries the secret in its query and that can't
// be reached must not put the secret in the status or the log; the same
// secret in the update that did go is the control, showing the template does fill it in.
func TestAddonDDNS(t *testing.T) {
	l := newADLab(t)
	k := newADKey(t)
	l.trust("lab:" + k.Public().String())
	wan := newNS(t, "wan")
	veth(t, l.b.NS, "wan0", wan, "e0")
	wan.IP("addr", "add", ctWAN4+"/24", "dev", "e0")
	wan.IP("-6", "addr", "add", ctWAN6+"/64", "dev", "e0", "nodad")
	srv := startDDNSServer(t, wan, "0.0.0.0:80", "[::]:80")

	code, out := l.install(l.packAddon("ddns.fwa", "ddns", "lab", "0.1.0", k), nil)
	if code != 200 || out["installed"] != true {
		t.Fatalf("install: %d %v\n%s", code, out, l.b.Log())
	}
	l.restart()
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": ctWANGW4 + "/24", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": ctWANGW6 + "/64", "interface": "wan0", "no-dad": true})
	x.Add("/system/addon", obj{"name": "ddns", "disabled": false})
	x.Commit()
	eventually(t, 60*time.Second, "the addon runs", func() bool { return fmt.Sprint(l.b.Status("/system/addon", "ddns")["state"]) == "running" })

	const secret = "tok-net-test-5Hj2"
	x = l.b.Begin()
	r4 := x.Add("/addon/ddns/record", obj{"name": "v4", "hostname": "home4.example.net", "protocol": "dyndns2", "url": "http://" + ctWAN4 + "/nic/update",
		"allow-plain-http": true, "username": "u4", "password": secret, "ipv4-from": []string{"192.0.2.55"}, "verify": false})
	r6 := x.Add("/addon/ddns/record", obj{"name": "v6", "hostname": "home6.example.net", "protocol": "dyndns2", "url": "http://[" + ctWAN6 + "]/nic/update",
		"allow-plain-http": true, "username": "u6", "password": secret, "ipv6-from": []string{"2001:db8:77::55"}, "verify": false})
	x.Commit()
	want := func(sub ...string) bool {
		for _, ln := range srv.all() {
			ok := true
			for _, s := range sub {
				ok = ok && strings.Contains(ln, s)
			}
			if ok {
				return true
			}
		}
		return false
	}
	eventually(t, 90*time.Second, "both updates reach the server", func() bool {
		return want("hostname=home4.example.net", "myip=192.0.2.55") && want("hostname=home6.example.net", "myip=2001%3Adb8%3A77%3A%3A55")
	})
	// Each over its own family: the server saw a v4 client for one and a v6 client for the other.
	for _, ln := range srv.all() {
		switch {
		case strings.Contains(ln, "home4.example.net") && strings.Contains(ln, "from=["):
			t.Errorf("the IPv4 update came over IPv6: %s", ln)
		case strings.Contains(ln, "home6.example.net") && !strings.Contains(ln, "from=["):
			t.Errorf("the IPv6 update came over IPv4: %s", ln)
		}
	}
	for _, id := range []string{r4, r6} {
		t.Logf("record status: %v", l.b.Status("/addon/ddns/record", id))
	}

	// The secret in a URL that can't be reached.
	x = l.b.Begin()
	bad := x.Add("/addon/ddns/record", obj{"name": "tok", "hostname": "tok.example.net", "protocol": "http", "url": "http://127.0.0.1/set?token={password}&h={hostname}",
		"allow-plain-http": true, "auth": "none", "password": secret, "ipv4-from": []string{"192.0.2.56"}, "verify": false})
	x.Add("/addon/ddns/record", obj{"name": "tok-ok", "hostname": "tok-ok.example.net", "protocol": "http", "url": "http://" + ctWAN4 + "/set?token={password}&myip={ipv4}",
		"allow-plain-http": true, "auth": "none", "password": secret, "ipv4-from": []string{"192.0.2.57"}, "verify": false})
	x.Commit()
	eventually(t, 90*time.Second, "the template's update goes out with the token", func() bool { return want("/set?token="+secret, "myip=192.0.2.57") })
	var st obj
	eventually(t, 90*time.Second, "the unreachable record reports a failure", func() bool {
		st = l.b.Status("/addon/ddns/record", bad)
		return strings.Contains(fmt.Sprint(st), "no answer") || strings.Contains(fmt.Sprint(st), "refused")
	})
	if strings.Contains(fmt.Sprint(st), secret) {
		t.Errorf("the record's status holds the secret: %v", st)
	}
	_, logData := l.b.do("POST", "/rest/system/addon/ddns/action/logs", "", obj{"lines": 1000})
	if strings.Contains(string(logData), secret) || strings.Contains(l.b.Log(), secret) {
		t.Errorf("the secret is in the addon's log or the core's")
	}
}
