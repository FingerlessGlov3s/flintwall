package main

import (
	"os"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
	"flintwall.org/flintwall/sdk/addon"
	sdkfake "flintwall.org/flintwall/sdk/addon/fake"
)

func freePort(t *testing.T) uint16 {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

func setup(t *testing.T) (*sdkfake.Server, *manager, uint16) {
	f := sdkfake.New()
	f.Rows[instancePath] = []map[string]any{{"id": "I1", "name": "lan", "port-map": "PM1", "wan": "wan0", "interfaces": []any{"lo"}}}
	f.Rows[rulePath] = []map[string]any{}
	f.Rows[wgPath] = []map[string]any{{"id": "W1", "name": "wg0", "listen-port": 51820}}
	f.Kernel[addrPath] = []map[string]any{{"address": "127.0.0.1/8", "interface": "lo"}, {"address": "203.0.113.1/24", "interface": "wan0"}}
	f.PublishAt[entryPath] = "map=PM1"
	api := httptest.NewServer(f)
	t.Cleanup(api.Close)
	port := freePort(t)
	m := newManager(addon.NewHTTP(http.DefaultClient, api.URL), t.TempDir(), port)
	m.index = func(name string) (int, error) { return map[string]int{"lo": 1, "lan0": 3}[name], nil }
	t.Cleanup(m.srv.close)
	return f, m, port
}

// sayRole delivers the box's HA role as the event connection does: the test never sets publish by hand.
func sayRole(m *manager, role string) {
	m.onEvent(addon.HAEvent, map[string]json.RawMessage{"box": json.RawMessage(`{"role":"` + role + `"}`)})
}

// setupActive is setup with the role "disabled" (no HA) heard, as on a box with no pair.
func setupActive(t *testing.T) (*sdkfake.Server, *manager, uint16) {
	f, m, port := setup(t)
	sayRole(m, "disabled")
	<-m.poke // the role event woke the pass, as the test of wakes needs it not to have
	return f, m, port
}

func ask(t *testing.T, to netip.AddrPort, pkt []byte) []byte {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(pkt)
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func natpmpMap(op byte, in, sugg uint16, life uint32) []byte {
	b := []byte{0, op, 0, 0}
	b = binary.BigEndian.AppendUint16(b, in)
	b = binary.BigEndian.AppendUint16(b, sugg)
	return binary.BigEndian.AppendUint32(b, life)
}

func entries(f *sdkfake.Server) []map[string]any {
	var out []map[string]any
	for k, v := range f.Published {
		if strings.HasPrefix(k, entryPath+"/") {
			out = append(out, v)
		}
	}
	return out
}

// Through the sockets and the addon API: a NAT-PMP request on a served address maps the device's
// port into the granted port map, and the WAN's address is what's reported; an address that isn't
// served gets no answer, as the control; the instance row's status says so; a WireGuard listen port
// is never given; disabling the instance withdraws its entries.
func TestNATPMPThroughTheAPI(t *testing.T) {
	f, m, port := setupActive(t)
	ctx := context.Background()
	if err := m.pass(ctx); err != nil {
		t.Fatal(err)
	}
	srv := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	r := ask(t, srv, []byte{0, 0})
	if len(r) != 12 || netip.AddrFrom4([4]byte(r[8:12])).String() != "203.0.113.1" {
		t.Fatalf("external address: %v", r)
	}
	r = ask(t, srv, natpmpMap(2, 6881, 6881, 3600))
	if len(r) != 16 || binary.BigEndian.Uint16(r[2:]) != 0 || binary.BigEndian.Uint16(r[10:]) != 6881 {
		t.Fatalf("map: %v", r)
	}
	es := entries(f)
	if len(es) != 1 || es[0]["map"] != "PM1" || es[0]["protocol"] != "tcp" || es[0]["external-port"] != float64(6881) ||
		es[0]["to-address"] != "127.0.0.1" || es[0]["to-port"] != float64(6881) {
		t.Fatalf("entries: %v", es)
	}
	r = ask(t, srv, natpmpMap(1, 51820, 51820, 3600))
	if binary.BigEndian.Uint16(r[10:]) == 51820 {
		t.Fatal("the WireGuard listen port was mapped")
	}
	if r := ask(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port), []byte{0, 0}); r != nil {
		t.Fatalf("an address not served answered: %v", r)
	}
	m.pass(ctx)
	if st := f.RowStatus[instancePath+"/I1"]; st["state"] != "serving" || st["mappings"] != float64(2) || st["external-address"] != "203.0.113.1" {
		t.Fatalf("status %v", st)
	}
	f.Rows[instancePath][0]["disabled"] = true
	m.pass(ctx)
	if es := entries(f); len(es) != 0 {
		t.Fatalf("disabled, entries left: %v", es)
	}
	if r := ask(t, srv, []byte{0, 0}); r != nil {
		t.Fatal("a disabled instance answered")
	}
}

// A WAN address change resets the epoch; a private one refuses mappings with a status saying why.
func TestWANChange(t *testing.T) {
	f, m, port := setupActive(t)
	ctx := context.Background()
	m.pass(ctx)
	srv := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	f.Kernel[addrPath][1] = map[string]any{"address": "100.64.0.2/10", "interface": "wan0"}
	m.pass(ctx)
	if st := f.RowStatus[instancePath+"/I1"]; st["state"] != "private-external" {
		t.Fatalf("status %v", st)
	}
	if r := ask(t, srv, natpmpMap(1, 7000, 0, 3600)); binary.BigEndian.Uint16(r[2:]) != 3 {
		t.Fatalf("a mapping behind another NAT: %v", r)
	}
	f.Rows[instancePath][0]["allow-private-external"] = true
	m.pass(ctx)
	if r := ask(t, srv, natpmpMap(1, 7000, 0, 3600)); binary.BigEndian.Uint16(r[2:]) != 0 {
		t.Fatalf("allowed: %v", r)
	}
}

// An IPv6 pinhole's entry carries no to-port, as nothing translates IPv6.
func TestPinholeEntry(t *testing.T) {
	f, m, _ := setupActive(t)
	b := &sdkBox{m: m, cfg: config{Name: "lan", PortMap: "PM1"}}
	if _, err := b.Publish(context.Background(), table.Mapping{Proto: "udp", Internal: netip.MustParseAddr("2001:db8:1::20"), InternalPort: 8443, ExternalPort: 8443, Via: "pcp"}); err != nil {
		t.Fatal(err)
	}
	es := entries(f)
	if _, ok := es[0]["to-port"]; len(es) != 1 || ok || es[0]["to-address"] != "2001:db8:1::20" || es[0]["external-port"] != float64(8443) {
		t.Fatalf("%v", es)
	}
}

// What the addon can't use is refused at commit, with a usable row as the control.
func TestValidate(t *testing.T) {
	_, m, _ := setupActive(t)
	good := map[string]any{"id": "I1", "name": "lan", "port-map": "PM1", "wan": "wan0", "interfaces": []any{"lan0"}}
	with := func(k string, v any) map[string]any {
		r := map[string]any{}
		for a, b := range good {
			r[a] = b
		}
		r[k] = v
		return r
	}
	check := func(path string, row map[string]any) int {
		return len(m.validate(context.Background(), addon.ValidateRequest{Changes: []addon.RowChange{{Path: path, ID: "x", Op: "add", Row: row}}}))
	}
	if check(instancePath, good) != 0 {
		t.Fatal("the good row refused")
	}
	for name, row := range map[string]map[string]any{"serving its wan": with("interfaces", []any{"wan0"}), "nothing on": with("nat-pmp", false),
		"lifetimes crossed": with("min-lifetime", "3h"), "a bad reserved port": with("reserved-ports", []any{"tcp/0"})} {
		if name == "nothing on" {
			row["pcp"] = false
		}
		if check(instancePath, row) != 1 {
			t.Errorf("%s accepted", name)
		}
	}
	if check(rulePath, map[string]any{"instance": "I1", "action": "allow", "external-ports": "1024-65535"}) != 0 {
		t.Fatal("a good rule refused")
	}
	if check(rulePath, map[string]any{"instance": "I1", "action": "allow", "external-ports": "9-1"}) != 1 {
		t.Fatal("a bad range accepted")
	}
}

// UPnP through its sockets: a search on the served interface is answered with the served address's
// description, and the AddPortMapping that follows maps the device into the granted port map, as
// NAT-PMP's does. A search from outside the interface's prefixes gets nothing, as the control.
func TestUPnPThroughTheSockets(t *testing.T) {
	f, m, _ := setupActive(t)
	f.Rows[instancePath][0]["upnp"] = "igd1"
	f.Rows[instancePath][0]["nat-pmp"] = false
	f.Rows[instancePath][0]["pcp"] = false
	hp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.up.httpPort = uint16(hp.Addr().(*net.TCPAddr).Port)
	hp.Close()
	var ssdp *net.UDPConn
	m.up.listen = func(network, ifname string, _ int, _ *net.UDPAddr) (*net.UDPConn, error) {
		if network != "udp4" || ifname != "lo" {
			return nil, net.UnknownNetworkError(network)
		}
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		ssdp = c
		return c, err
	}
	t.Cleanup(m.up.close)
	if err := m.pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ssdp == nil {
		t.Fatal("no SSDP socket")
	}
	search := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
	got := ask(t, ssdp.LocalAddr().(*net.UDPAddr).AddrPort(), search)
	want := "LOCATION: http://127.0.0.1:" + strconv.Itoa(int(m.up.httpPort)) + "/rootDesc.xml"
	if !strings.Contains(string(got), want) {
		t.Fatalf("search answer %q, want %s", got, want)
	}
	resp, err := http.Get(strings.TrimPrefix(want, "LOCATION: "))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("description: %v %v", resp, err)
	}
	resp.Body.Close()
	body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMapping xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">` +
		`<NewRemoteHost></NewRemoteHost><NewExternalPort>8080</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>80</NewInternalPort>` +
		`<NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>console</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>`
	req, _ := http.NewRequest("POST", "http://127.0.0.1:"+strconv.Itoa(int(m.up.httpPort))+"/ctl/IPConn", strings.NewReader(body))
	req.Header.Set("SOAPACTION", `"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"`)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("AddPortMapping: %v %v", resp, err)
	}
	resp.Body.Close()
	es := entries(f)
	if len(es) != 1 || es[0]["external-port"] != float64(8080) || es[0]["to-port"] != float64(80) || !strings.Contains(es[0]["description"].(string), "upnp console") {
		t.Fatalf("entries %v", es)
	}
	// The control: the instance's prefixes don't hold this source, so the search isn't answered.
	m.up.mu.Lock()
	for _, sc := range m.up.ssdp {
		sc.addrs = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	}
	m.up.mu.Unlock()
	if got := ask(t, ssdp.LocalAddr().(*net.UDPAddr).AddrPort(), search); got != nil {
		t.Errorf("answered a device outside the interface's prefixes: %q", got)
	}
}

// The control and description servers answer only a request that names the address they are
// bound to (an IP literal with the port) and carries no Origin, so a web page that has its own name point
// at the gateway (DNS rebinding) is refused and maps nothing. The control is the same request with the
// bound address as its Host, which maps the device; both families.
func TestUPnPControlChecksHost(t *testing.T) {
	for _, c := range []struct{ name, addr, host string }{{"IPv4", "127.0.0.1", "127.0.0.1"}, {"IPv6", "::1", "[::1]"}} {
		t.Run(c.name, func(t *testing.T) {
			f, m, _ := setupActive(t)
			f.Rows[instancePath][0]["upnp"] = "igd2"
			f.Rows[instancePath][0]["nat-pmp"] = false
			f.Rows[instancePath][0]["pcp"] = false
			f.Rows[instancePath][0]["ipv6-pinholes"] = true
			table := addrPath
			if strings.Contains(c.addr, ":") {
				table = addr6Path
			}
			f.Kernel[table] = append(f.Kernel[table], map[string]any{"address": c.addr + "/" + map[string]string{"127.0.0.1": "8", "::1": "128"}[c.addr], "interface": "lo"})
			hp, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			m.up.httpPort = uint16(hp.Addr().(*net.TCPAddr).Port)
			hp.Close()
			m.up.listen = func(network, ifname string, _ int, _ *net.UDPAddr) (*net.UDPConn, error) {
				return nil, net.UnknownNetworkError(network)
			}
			m.up.errors = func(error) {}
			t.Cleanup(m.up.close)
			if err := m.pass(context.Background()); err != nil {
				t.Fatal(err)
			}
			port := strconv.Itoa(int(m.up.httpPort))
			base := "http://" + net.JoinHostPort(c.addr, port)
			body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMapping xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">` +
				`<NewRemoteHost></NewRemoteHost><NewExternalPort>33890</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>3389</NewInternalPort>` +
				`<NewInternalClient>` + c.addr + `</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>x</NewPortMappingDescription><NewLeaseDuration>3600</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>`
			send := func(host, origin string) int {
				req, _ := http.NewRequest("POST", base+"/ctl/IPConn", strings.NewReader(body))
				req.Header.Set("SOAPACTION", `"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"`)
				req.Host = host
				if origin != "" {
					req.Header.Set("Origin", origin)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				return resp.StatusCode
			}
			for name, tc := range map[string]struct{ host, origin string }{
				"a rebound name":      {"rebind.attacker.example:" + port, "http://rebind.attacker.example:" + port},
				"a name, no Origin":   {"rebind.attacker.example:" + port, ""},
				"no port":             {c.host, ""},
				"another port":        {c.host + ":1", ""},
				"another address":     {"192.0.2.99:" + port, ""},
				"the address, Origin": {c.host + ":" + port, "http://rebind.attacker.example"},
			} {
				host := tc.host
				if name == "no port" {
					host = strings.Trim(c.host, "[]")
				}
				if got := send(host, tc.origin); got != http.StatusForbidden {
					t.Errorf("%s: status %d, want 403", name, got)
				}
			}
			if es := entries(f); len(es) != 0 {
				t.Fatalf("a refused request still mapped: %v", es)
			}
			// The control: the bound address as the Host, and nothing else.
			if c.addr == "127.0.0.1" { // an IPv4 mapping is IPv4's; over IPv6 the control is the description
				if got := send(c.host+":"+port, ""); got != http.StatusOK {
					t.Fatalf("control: the bound address as Host: status %d", got)
				}
				if es := entries(f); len(es) != 1 || es[0]["external-port"] != float64(33890) {
					t.Fatalf("control: entries %v", es)
				}
			}
			// The description is held to the same rule.
			get := func(host string) int {
				req, _ := http.NewRequest("GET", base+"/rootDesc.xml", nil)
				req.Host = host
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				return resp.StatusCode
			}
			if got := get("rebind.attacker.example:" + port); got != http.StatusForbidden {
				t.Errorf("the description for a rebound name: %d", got)
			}
			if got := get(c.host + ":" + port); got != http.StatusOK {
				t.Errorf("control: the description for the bound address: %d", got)
			}
		})
	}
}

// In the sandbox Go has no name for an interface, so a link-local source's zone reads as the
// interface's number: a search from it is served, from the other interface (another number, another
// name) it is not, and from an address inside the interface's prefix either way.
func TestSSDPServesAZoneByNumberOrName(t *testing.T) {
	sc := &ssdpConn{ifname: "lan0", ifindex: 3, addrs: []netip.Prefix{netip.MustParsePrefix("2001:db8:2::1/64")}}
	for src, want := range map[string]bool{
		"fe80::20%3": true, "fe80::20%lan0": true, // the same link, by number and by name
		"fe80::20%4": false, "fe80::20%lan1": false, "fe80::20": false, // another link, and no link at all
		"2001:db8:2::20": true, "2001:db8:3::20": false,
	} {
		if got := sc.served(netip.MustParseAddr(src)); got != want {
			t.Errorf("served(%s) = %v, want %v", src, got, want)
		}
	}
}

// A WireGuard tunnel on listen-port auto holds the port the allocator gave it,
// read from the tunnel's status, so no device is given that UDP port; a tunnel whose status says nothing
// (not listening) holds none; and when the tunnel goes, its port can be mapped again. The controls are the
// explicit tunnel (51820, never given) and a port nothing holds.
func TestWireGuardAutoPortIsTakenWhileItIsHeld(t *testing.T) {
	f, m, port := setupActive(t)
	ctx := context.Background()
	f.Rows[wgPath] = append(f.Rows[wgPath],
		map[string]any{"id": "W2", "name": "wg1", "listen-port": "auto"},
		map[string]any{"id": "W3", "name": "wg2", "listen-port": "auto", "disabled": true})
	f.StatusOf[wgPath+"/W2"] = map[string]any{"listen-port": float64(51822)}
	if err := m.pass(ctx); err != nil {
		t.Fatal(err)
	}
	srv := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	got := func(op byte, want uint16) uint16 {
		r := ask(t, srv, natpmpMap(op, want, want, 3600))
		if len(r) != 16 || binary.BigEndian.Uint16(r[2:]) != 0 {
			t.Fatalf("map %d: %v", want, r)
		}
		// Each is asked once for the port itself; deleted again, so the next asks the same.
		ext := binary.BigEndian.Uint16(r[10:])
		ask(t, srv, natpmpMap(op, want, 0, 0))
		return ext
	}
	if ext := got(1, 51822); ext == 51822 {
		t.Error("the port of a tunnel on auto was mapped")
	}
	if ext := got(1, 51820); ext == 51820 {
		t.Error("control: the port of an explicit tunnel was mapped")
	}
	if ext := got(1, 51900); ext != 51900 {
		t.Errorf("control: a port nothing holds was given as %d", ext)
	}
	if ext := got(2, 51822); ext != 51822 {
		t.Errorf("control: the same port over tcp, which the tunnel does not hold, was given as %d", ext)
	}
	// The tunnel goes: its port is free to map again.
	f.Rows[wgPath] = f.Rows[wgPath][:1]
	if err := m.pass(ctx); err != nil {
		t.Fatal(err)
	}
	if ext := got(1, 51822); ext != 51822 {
		t.Errorf("the port stayed taken after its tunnel was gone: %d", ext)
	}
	if ext := got(1, 51820); ext == 51820 {
		t.Error("control: the explicit tunnel's port was freed")
	}
}

// Idle connections to the UPnP port are bounded for one source, so a device cannot hold the
// addon's memory with them: the ninth from one address is closed at once, over IPv4 and over IPv6, and a
// request from a source with none open (the control: the other family's) is still served.
func TestUPnPPortBoundsIdleConnections(t *testing.T) {
	f, m, _ := setupActive(t)
	f.Rows[instancePath][0]["upnp"] = "igd1"
	f.Rows[instancePath][0]["nat-pmp"] = false
	f.Rows[instancePath][0]["pcp"] = false
	f.Kernel[addr6Path] = append(f.Kernel[addr6Path], map[string]any{"address": "::1/128", "interface": "lo"})
	hp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.up.httpPort = uint16(hp.Addr().(*net.TCPAddr).Port)
	hp.Close()
	m.up.listen = func(network, ifname string, _ int, _ *net.UDPAddr) (*net.UDPConn, error) {
		return nil, net.UnknownNetworkError(network)
	}
	m.up.errors = func(error) {}
	t.Cleanup(m.up.close)
	if err := m.pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(int(m.up.httpPort))
	for _, addr := range []string{"127.0.0.1", "::1"} {
		var held []net.Conn
		for i := 0; i < maxHTTPConnsPerSource; i++ {
			c, err := net.Dial("tcp", net.JoinHostPort(addr, port))
			if err != nil {
				t.Fatalf("%s: connection %d: %v", addr, i, err)
			}
			held = append(held, c)
		}
		over, err := net.Dial("tcp", net.JoinHostPort(addr, port))
		if err != nil {
			t.Fatal(err)
		}
		over.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := over.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
			t.Errorf("%s: the connection over the limit was kept: %v", addr, err)
		}
		over.Close()
		for _, c := range held {
			c.Close()
		}
	}
	// With the other family's connections gone, and this one's too, a request is served.
	for _, addr := range []string{"127.0.0.1", "::1"} {
		resp, err := http.Get("http://" + net.JoinHostPort(addr, port) + "/rootDesc.xml")
		if err != nil || resp.StatusCode != 200 {
			t.Errorf("control, %s: %v %v", addr, resp, err)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
}

// A thousand neighbour changes and lease changes wake the pass not once, and the state they
// carry is taken all the same; an address change wakes it (the control). Both families' neighbours.
func TestOnlyAnAddressChangeWakesThePass(t *testing.T) {
	_, m, _ := setupActive(t)
	for i := 0; i < 1000; i++ {
		m.onEvent("neighbor", map[string]json.RawMessage{
			"lo 192.0.2." + strconv.Itoa(i%250): json.RawMessage(`{"State":"reachable"}`),
			"lo 2001:db8:1::" + strconv.Itoa(i): json.RawMessage(`{"State":"stale"}`)})
		m.onEvent("dhcp.lease", map[string]json.RawMessage{"192.0.2.9": json.RawMessage(`{}`)})
	}
	select {
	case <-m.poke:
		t.Fatal("a neighbour or a lease change woke the pass")
	default:
	}
	if !m.neighKnown || !m.neighbours["2001:db8:1::999"] || !m.leases["192.0.2.9"] {
		t.Errorf("the state was not taken: %v %v", m.neighKnown, m.leases)
	}
	m.onEvent("interface.address", nil)
	select {
	case <-m.poke:
	default:
		t.Error("control: an address change did not wake the pass")
	}
}

// The standby box of a pair serves the protocols but makes no mapping and no entry, and says so; the
// active box, the same request, does (the control). Taking over starts a new epoch, and a box whose role
// has not been heard is quiet.
func TestStandbyServesButMapsNothing(t *testing.T) {
	f, m, port := setup(t)
	ctx := context.Background()
	srv := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	haEvent := func(role string) { sayRole(m, role) }
	code := func(r []byte) int { return int(binary.BigEndian.Uint16(r[2:])) }

	haEvent("active")
	m.pass(ctx)
	if r := ask(t, srv, natpmpMap(1, 7001, 0, 3600)); code(r) != 0 || len(entries(f)) != 1 {
		t.Fatalf("control, active: %v %v", r, entries(f))
	}

	haEvent("standby")
	m.pass(ctx)
	if es := entries(f); len(es) != 0 {
		t.Fatalf("going standby left entries %v", es)
	}
	if r := ask(t, srv, []byte{0, 0}); len(r) != 12 || code(r) == 0 {
		t.Fatalf("the standby should answer an external address request, with a failure: %v", r)
	}
	if r := ask(t, srv, natpmpMap(1, 7002, 0, 3600)); code(r) != 3 || len(entries(f)) != 0 {
		t.Fatalf("standby mapping: %v %v", r, entries(f))
	}
	if st := f.RowStatus[instancePath+"/I1"]; st["state"] != "standby" {
		t.Fatalf("status %v", st)
	}

	haEvent("active")
	m.pass(ctx)
	if r := ask(t, srv, natpmpMap(1, 7003, 0, 3600)); code(r) != 0 || len(entries(f)) != 1 {
		t.Fatalf("after taking over: %v %v", r, entries(f))
	}
	if st := f.RowStatus[instancePath+"/I1"]; st["state"] != "serving" {
		t.Fatalf("status %v", st)
	}

	// No role heard (the state with no box item): quiet, as a role that is not active.
	m.onEvent(addon.HAEvent, map[string]json.RawMessage{})
	m.pass(ctx)
	if r := ask(t, srv, natpmpMap(1, 7004, 0, 3600)); code(r) == 0 || len(entries(f)) != 0 {
		t.Fatalf("unknown role: %v %v", r, entries(f))
	}
}

// The addon starting beats the event that carries the box's role, as it does on any box at any
// restart. Nothing is withdrawn and the table is not emptied before the role comes: the saved mappings,
// their entries and the epoch are all there after it, for an IPv4 mapping and an IPv6 pinhole. The
// control is a role of standby: the same start then does withdraw. No test here sets publish by hand.
func TestRestartBeforeTheRoleKeepsTheMappings(t *testing.T) {
	for _, role := range []string{"disabled", "active", "standby"} {
		t.Run(role, func(t *testing.T) {
			f, m, port := setup(t)
			f.Kernel[addr6Path] = append(f.Kernel[addr6Path], map[string]any{"address": "2001:db8:1::1/64", "interface": "lo"})
			f.Rows[instancePath][0]["ipv6-pinholes"] = true
			ctx := context.Background()
			sayRole(m, "active")
			if err := m.pass(ctx); err != nil {
				t.Fatal(err)
			}
			srv := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
			if r := ask(t, srv, natpmpMap(1, 7001, 0, 3600)); binary.BigEndian.Uint16(r[2:]) != 0 {
				t.Fatalf("map: %v", r)
			}
			in := m.instances["I1"].in
			if _, c := in.Map(table.Request{Proto: "tcp", Source: netip.MustParseAddr("2001:db8:1::20"), Internal: netip.MustParseAddr("2001:db8:1::20"),
				InternalPort: 6882, SuggestedExternal: 6882, Lifetime: time.Hour}); c != table.OK {
				t.Fatalf("pinhole: %v", c)
			}
			if len(entries(f)) != 2 {
				t.Fatalf("setup: %v", entries(f))
			}
			epoch := in.Epoch()
			m.srv.close()

			// The restart: a new addon on the same data directory and the same box, its first pass before any event.
			m2 := newManager(m.c, m.dir, freePort(t))
			m2.index = m.index
			t.Cleanup(m2.srv.close)
			if err := m2.pass(ctx); err != nil {
				t.Fatal(err)
			}
			if len(entries(f)) != 2 {
				t.Fatalf("the first pass, before the role, left entries %v", entries(f))
			}
			var st struct{ Mappings map[string]json.RawMessage }
			b, err := os.ReadFile(m2.statePath("I1"))
			if err != nil || json.Unmarshal(b, &st) != nil || len(st.Mappings) != 2 {
				t.Fatalf("the saved table after the first pass: %v %s", err, b)
			}
			if got := f.RowStatus[instancePath+"/I1"]["message"]; got == nil || !strings.Contains(got.(string), "role") {
				t.Fatalf("the status doesn't say the role is not heard: %v", f.RowStatus[instancePath+"/I1"])
			}
			sayRole(m2, role)
			if err := m2.pass(ctx); err != nil {
				t.Fatal(err)
			}
			if role == "standby" {
				if len(entries(f)) != 0 {
					t.Fatalf("control: a standby kept entries %v", entries(f))
				}
				return
			}
			if len(entries(f)) != 2 {
				t.Fatalf("after the role %s: entries %v", role, entries(f))
			}
			if e := m2.instances["I1"].in.Epoch(); e < epoch {
				t.Fatalf("a new epoch started: %v -> %v", epoch, e)
			}
			if len(m2.instances["I1"].in.Of(netip.MustParseAddr("2001:db8:1::20"))) != 1 || len(m2.instances["I1"].in.Of(netip.MustParseAddr("127.0.0.1"))) != 1 {
				t.Fatal("the table lost a mapping")
			}
		})
	}
}

// Through the sockets and the API: a device maps UDP 7001 (NAT-PMP) while nothing listens there;
// then a WireGuard tunnel comes to it, one on auto that the kernel gave 7001 (its status says so) as
// well as one that names it. The next pass ends the mapping and its entry, says so in the status, and a
// refresh finds nothing; a mapping of another port stays (the control).
func TestAMappedPortTheBoxComesToIsEnded(t *testing.T) {
	for _, how := range []string{"named", "auto"} {
		t.Run(how, func(t *testing.T) {
			f, m, port := setupActive(t)
			ctx := context.Background()
			srv := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
			m.pass(ctx)
			for _, p := range []uint16{7001, 7002} {
				if r := ask(t, srv, natpmpMap(1, p, p, 3600)); binary.BigEndian.Uint16(r[2:]) != 0 || binary.BigEndian.Uint16(r[10:]) != p {
					t.Fatalf("map %d: %v", p, r)
				}
			}
			if len(entries(f)) != 2 {
				t.Fatalf("setup: %v", entries(f))
			}
			if how == "named" {
				f.Rows[wgPath] = append(f.Rows[wgPath], map[string]any{"id": "W2", "name": "wg1", "listen-port": 7001})
			} else {
				f.Rows[wgPath] = append(f.Rows[wgPath], map[string]any{"id": "W2", "name": "wg1", "listen-port": "auto"})
				f.StatusOf[wgPath+"/W2"] = map[string]any{"listen-port": float64(7001)}
			}
			if err := m.pass(ctx); err != nil {
				t.Fatal(err)
			}
			es := entries(f)
			if len(es) != 1 || es[0]["external-port"] != float64(7002) {
				t.Fatalf("entries after the tunnel: %v", es)
			}
			if st := f.RowStatus[instancePath+"/I1"]; !strings.Contains(st["message"].(string), "udp 7001") || st["mappings"] != float64(1) {
				t.Fatalf("status %v", st)
			}
			if r := ask(t, srv, natpmpMap(1, 7001, 7001, 3600)); binary.BigEndian.Uint16(r[10:]) == 7001 {
				t.Fatalf("a device mapped the tunnel's port again: %v", r)
			}
		})
	}
}
