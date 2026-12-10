package upnp

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
)

// mapper is the table NAT-PMP and PCP use, with an external address.
type mapper struct {
	mu  sync.Mutex
	t   *table.Table
	now time.Time
	ext netip.Addr
}

func (m *mapper) Map(r table.Request) (table.Mapping, table.Code) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.t.Map(r, m.now)
}
func (m *mapper) Of(dev netip.Addr) []table.Mapping {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.t.Of(dev)
}
func (m *mapper) External() (netip.Addr, table.Code) { return m.ext, table.OK }

var (
	t0     = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	devA   = netip.MustParseAddr("192.0.2.10")
	devB   = netip.MustParseAddr("192.0.2.11")
	dev6A  = netip.MustParseAddr("2001:db8:1::10")
	dev6B  = netip.MustParseAddr("2001:db8:1::11")
	extern = netip.MustParseAddr("203.0.113.1")
)

func rig(t *testing.T, v Version, pinholes, eventing bool) (*Handler, *mapper) {
	s := table.Defaults()
	s.Served = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	s.IPv6Pinholes = pinholes
	tb := table.New(s)
	tb.Rand = func(n int) int { return 40000 - 1024 }
	m := &mapper{t: tb, now: t0, ext: extern}
	h := &Handler{C: Config{Version: v, UUID: "00000000-0000-4000-8000-000000000001", Pinholes: pinholes, Eventing: eventing, MaxLifetime: 2 * time.Hour},
		M: m, Now: func() time.Time { return t0 }, Events: &Events{Now: func() time.Time { return t0 }}}
	return h, m
}

// soap posts one action from a device and returns the status and the response's arguments, or the
// UPnP error code.
func soap(t *testing.T, h *Handler, from netip.Addr, path, urn, action string, args ...string) (int, map[string]string) {
	t.Helper()
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:` + action + ` xmlns:u="` + urn + `">`)
	for i := 0; i+1 < len(args); i += 2 {
		b.WriteString("<" + args[i] + ">" + args[i+1] + "</" + args[i] + ">")
	}
	b.WriteString(`</u:` + action + `></s:Body></s:Envelope>`)
	req := httptest.NewRequest("POST", path, strings.NewReader(b.String()))
	req.Header.Set("SOAPACTION", `"`+urn+"#"+action+`"`)
	req.RemoteAddr = netip.AddrPortFrom(from, 50000).String()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	out := map[string]string{}
	d := xml.NewDecoder(w.Body)
	var cur string
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			cur = e.Name.Local
		case xml.CharData:
			if cur != "" {
				out[cur] += string(e)
			}
		case xml.EndElement:
			cur = ""
		}
	}
	return w.Code, out
}

func add(t *testing.T, h *Handler, v string, from netip.Addr, ext, in, client, lease string) (int, map[string]string) {
	return soap(t, h, from, pathIPConn, urnIPConn+v, "AddPortMapping", "NewRemoteHost", "", "NewExternalPort", ext, "NewProtocol", "TCP",
		"NewInternalPort", in, "NewInternalClient", client, "NewEnabled", "1", "NewPortMappingDescription", "game", "NewLeaseDuration", lease)
}

// T-PMAP's UPnP half: a device maps itself and sees its own mapping; another device can't map,
// see, list or delete it. Each refusal beside the control that works.
func TestIGDMapsOnlyItself(t *testing.T) {
	h, m := rig(t, IGD1, false, false)
	if code, out := add(t, h, "1", devA, "8080", "80", devA.String(), "3600"); code != 200 {
		t.Fatalf("the control: %d %v", code, out)
	}
	if mm := m.Of(devA); len(mm) != 1 || mm[0].ExternalPort != 8080 || mm[0].Via != "upnp" || mm[0].Description != "game" {
		t.Fatalf("mappings %+v", mm)
	}
	// For another device.
	if code, out := add(t, h, "1", devB, "8081", "80", devA.String(), "3600"); code != 500 || out["errorCode"] != "606" {
		t.Errorf("mapping another device: %d %v", code, out)
	}
	// The port taken.
	if code, out := add(t, h, "1", devB, "8080", "80", devB.String(), "3600"); code != 500 || out["errorCode"] != "718" {
		t.Errorf("a taken port: %d %v", code, out)
	}
	// Seen by its device alone.
	if code, out := soap(t, h, devA, pathIPConn, urnIPConn+"1", "GetSpecificPortMappingEntry", "NewRemoteHost", "", "NewExternalPort", "8080", "NewProtocol", "TCP"); code != 200 || out["NewInternalClient"] != devA.String() || out["NewLeaseDuration"] != "3600" {
		t.Errorf("its own: %d %v", code, out)
	}
	if code, out := soap(t, h, devB, pathIPConn, urnIPConn+"1", "GetSpecificPortMappingEntry", "NewRemoteHost", "", "NewExternalPort", "8080", "NewProtocol", "TCP"); code != 500 || out["errorCode"] != "714" {
		t.Errorf("another's: %d %v", code, out)
	}
	if code, out := soap(t, h, devB, pathIPConn, urnIPConn+"1", "GetGenericPortMappingEntry", "NewPortMappingIndex", "0"); code != 500 || out["errorCode"] != "713" {
		t.Errorf("another's in the list: %d %v", code, out)
	}
	if code, out := soap(t, h, devA, pathIPConn, urnIPConn+"1", "GetGenericPortMappingEntry", "NewPortMappingIndex", "0"); code != 200 || out["NewExternalPort"] != "8080" {
		t.Errorf("its own in the list: %d %v", code, out)
	}
	// Deleted by its device alone.
	if code, out := soap(t, h, devB, pathIPConn, urnIPConn+"1", "DeletePortMapping", "NewRemoteHost", "", "NewExternalPort", "8080", "NewProtocol", "TCP"); code != 500 || len(m.Of(devA)) != 1 {
		t.Errorf("another deleting it: %d %v", code, out)
	}
	if code, out := soap(t, h, devA, pathIPConn, urnIPConn+"1", "DeletePortMapping", "NewRemoteHost", "", "NewExternalPort", "8080", "NewProtocol", "TCP"); code != 200 || len(m.Of(devA)) != 0 {
		t.Errorf("deleting its own: %d %v", code, out)
	}
	if code, out := soap(t, h, devA, pathIPConn, urnIPConn+"1", "GetExternalIPAddress"); code != 200 || out["NewExternalIPAddress"] != extern.String() {
		t.Errorf("external address: %d %v", code, out)
	}
}

// Wildcards, a remote host, low ports and IGD:1's lease 0, each refused or bounded, with controls.
func TestIGDLimits(t *testing.T) {
	h, m := rig(t, IGD1, false, false)
	for _, c := range []struct {
		ext, in, lease, code string
	}{{"0", "80", "60", "716"}, {"8080", "0", "60", "732"}, {"80", "80", "60", "606"}} {
		if code, out := add(t, h, "1", devA, c.ext, c.in, devA.String(), c.lease); code != 500 || out["errorCode"] != c.code {
			t.Errorf("%+v: %d %v", c, code, out)
		}
	}
	if code, out := soap(t, h, devA, pathIPConn, urnIPConn+"1", "AddPortMapping", "NewRemoteHost", "198.51.100.7", "NewExternalPort", "8080", "NewProtocol", "TCP",
		"NewInternalPort", "80", "NewInternalClient", devA.String(), "NewEnabled", "1", "NewPortMappingDescription", "", "NewLeaseDuration", "60"); code != 500 || out["errorCode"] != "726" {
		t.Errorf("a remote host: %d %v", code, out)
	}
	// Lease 0, for ever in IGD:1, is max-lifetime; a short one is raised to min-lifetime.
	add(t, h, "1", devA, "8080", "80", devA.String(), "0")
	add(t, h, "1", devA, "8081", "81", devA.String(), "10")
	for _, mm := range m.Of(devA) {
		want := map[uint16]time.Duration{8080: 2 * time.Hour, 8081: 120 * time.Second}[mm.ExternalPort]
		if got := mm.Expires.Sub(t0); got != want {
			t.Errorf("port %d lasts %s, want %s", mm.ExternalPort, got, want)
		}
	}
	// IGD:2's own actions aren't IGD:1's.
	if code, out := soap(t, h, devA, pathIPConn, urnIPConn+"2", "AddAnyPortMapping"); code != 500 || out["errorCode"] != "401" {
		t.Errorf("WANIPConnection:2 on IGD:1: %d %v", code, out)
	}
}

// IGD:2: AddAnyPortMapping picks a free port when the one asked is taken; lease 0 is refused;
// IPv6 pinholes need ipv6-pinholes, map only the device itself and are updated and deleted by it
// alone.
func TestIGD2AndPinholes(t *testing.T) {
	h, m := rig(t, IGD2, true, false)
	add(t, h, "2", devA, "8080", "80", devA.String(), "3600")
	if code, out := soap(t, h, devB, pathIPConn, urnIPConn+"2", "AddAnyPortMapping", "NewRemoteHost", "", "NewExternalPort", "8080", "NewProtocol", "TCP",
		"NewInternalPort", "80", "NewInternalClient", devB.String(), "NewEnabled", "1", "NewPortMappingDescription", "", "NewLeaseDuration", "3600"); code != 200 || out["NewReservedPort"] != "40000" {
		t.Errorf("AddAnyPortMapping: %d %v", code, out)
	}
	if code, out := add(t, h, "2", devA, "8082", "82", devA.String(), "0"); code != 500 || out["errorCode"] != "402" {
		t.Errorf("IGD:2 lease 0: %d %v", code, out)
	}
	pin := func(from netip.Addr, client, port string) (int, map[string]string) {
		return soap(t, h, from, pathIPv6FC, urnIPv6FC, "AddPinhole", "RemoteHost", "", "RemotePort", "0", "InternalClient", client, "InternalPort", port, "Protocol", "6", "LeaseTime", "3600")
	}
	code, out := pin(dev6A, dev6A.String(), "8443")
	if code != 200 || out["UniqueID"] == "" {
		t.Fatalf("the control pinhole: %d %v", code, out)
	}
	id := out["UniqueID"]
	if mm := m.Of(dev6A); len(mm) != 1 || mm[0].ExternalPort != 8443 {
		t.Fatalf("pinholes %+v", mm)
	}
	if code, out := pin(dev6B, dev6A.String(), "8444"); code != 500 || out["errorCode"] != "606" {
		t.Errorf("a pinhole to another device: %d %v", code, out)
	}
	if code, out := soap(t, h, dev6B, pathIPv6FC, urnIPv6FC, "DeletePinhole", "UniqueID", id); code != 500 || out["errorCode"] != "606" || len(m.Of(dev6A)) != 1 {
		t.Errorf("another deleting it: %d %v", code, out)
	}
	if code, out := soap(t, h, dev6A, pathIPv6FC, urnIPv6FC, "UpdatePinhole", "UniqueID", id, "NewLeaseTime", "600"); code != 200 || m.Of(dev6A)[0].Expires.Sub(t0) != 600*time.Second {
		t.Errorf("updating its own: %d %v", code, out)
	}
	if code, out := soap(t, h, dev6A, pathIPv6FC, urnIPv6FC, "DeletePinhole", "UniqueID", id); code != 200 || len(m.Of(dev6A)) != 0 {
		t.Errorf("deleting its own: %d %v", code, out)
	}
	if code, out := soap(t, h, dev6A, pathIPv6FC, urnIPv6FC, "AddPinhole", "RemoteHost", "", "RemotePort", "0", "InternalClient", dev6A.String(), "InternalPort", "8443", "Protocol", "65535", "LeaseTime", "60"); code != 500 || out["errorCode"] != "707" {
		t.Errorf("every protocol: %d %v", code, out)
	}

	// With ipv6-pinholes off: refused, and the firewall status says so.
	h, m = rig(t, IGD2, false, false)
	if code, out := pin(dev6A, dev6A.String(), "8443"); code != 500 || out["errorCode"] != "703" || len(m.Of(dev6A)) != 0 {
		t.Errorf("pinholes off: %d %v", code, out)
	}
	if _, out := soap(t, h, dev6A, pathIPv6FC, urnIPv6FC, "GetFirewallStatus"); out["InboundPinholeAllowed"] != "0" {
		t.Errorf("firewall status %v", out)
	}
	// IGD:1 has no IPv6 firewall control.
	h, _ = rig(t, IGD1, true, false)
	if code, _ := pin(dev6A, dev6A.String(), "8443"); code != 404 {
		t.Errorf("WANIPv6FirewallControl on IGD:1: %d", code)
	}
}

// The description has generic values and no presentation URL; off serves nothing.
func TestDescription(t *testing.T) {
	h, _ := rig(t, IGD2, false, false)
	req := httptest.NewRequest("GET", pathDesc, nil)
	req.RemoteAddr = "192.0.2.10:5000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	body, _ := io.ReadAll(w.Body)
	for _, want := range []string{urnIGD + "2", urnIPConn + "2", urnIPv6FC, "<manufacturer>Generic</manufacturer>"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"presentationURL", "serialNumber", "Flintwall", "flintwall", "modelNumber"} {
		if strings.Contains(string(body), bad) {
			t.Errorf("the description has %q", bad)
		}
	}
	var x struct{}
	if err := xml.Unmarshal(body, &x); err != nil {
		t.Errorf("not XML: %v", err)
	}
	h.C.Version = Off
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 404 {
		t.Errorf("off: %d", w.Code)
	}
}

// Eventing: off refuses SUBSCRIBE; on, a callback to any address but the subscriber's own is
// refused, and the subscriber's own gets the initial event.
func TestEventingCallbacksOnlyToTheSubscriber(t *testing.T) {
	sub := func(h *Handler, from netip.Addr, cb string) int {
		req := httptest.NewRequest("SUBSCRIBE", pathEvIP, nil)
		req.RemoteAddr = netip.AddrPortFrom(from, 50000).String()
		req.Header.Set("CALLBACK", "<"+cb+">")
		req.Header.Set("NT", "upnp:event")
		req.Header.Set("TIMEOUT", "Second-300")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	h, _ := rig(t, IGD1, false, false)
	if code := sub(h, devA, "http://192.0.2.10:49152/ev"); code != 503 {
		t.Errorf("eventing off: %d", code)
	}
	h, _ = rig(t, IGD1, false, true)
	sent := make(chan string, 4)
	h.Events.Send = func(cb string, _ http.Header, body string) error { sent <- cb + " " + body; return nil }
	for _, cb := range []string{"http://198.51.100.7:80/", "http://192.0.2.11:49152/ev", "http://[2001:db8::7]:80/"} {
		if code := sub(h, devA, cb); code != 412 {
			t.Errorf("callback %s: %d", cb, code)
		}
	}
	if code := sub(h, devA, "http://192.0.2.10:49152/ev"); code != 200 {
		t.Fatalf("its own callback: %d", code)
	}
	select {
	case got := <-sent:
		if !strings.HasPrefix(got, "http://192.0.2.10:49152/ev ") || !strings.Contains(got, extern.String()) {
			t.Errorf("event %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no initial event")
	}
}

// The callback check and the NOTIFY must read one host. A userinfo trick makes a
// hand-written split see the subscriber while the URL parser sends to someone else. Each bypass is
// refused (IPv4 and IPv6), with the plain own-address callback accepted as the control.
func TestEventingCallbackUserinfoBypass(t *testing.T) {
	sub := func(h *Handler, from netip.Addr, cb string) int {
		req := httptest.NewRequest("SUBSCRIBE", pathEvIP, nil)
		req.RemoteAddr = netip.AddrPortFrom(from, 50000).String()
		req.Header.Set("CALLBACK", "<"+cb+">")
		req.Header.Set("NT", "upnp:event")
		req.Header.Set("TIMEOUT", "Second-300")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	h, _ := rig(t, IGD1, true, true)
	sent := make(chan string, 8)
	h.Events.Send = func(cb string, _ http.Header, _ string) error { sent <- cb; return nil }
	bad := map[netip.Addr][]string{
		devA: {"http://192.0.2.10:80@192.0.2.99/x", "http://192.0.2.10@192.0.2.99/x", "http://192.0.2.10:80@[2001:db8::99]/x",
			"http://192.0.2.10:80\\@192.0.2.99/x", "https://192.0.2.10/x", "http://192.0.2.10:99999999999/x"},
		dev6A: {"http://[2001:db8:1::10]:80@[2001:db8:1::99]/x", "http://[2001:db8:1::10]@192.0.2.99/x", "http://[2001:db8:1::10]:80@192.0.2.99/x"},
	}
	for dev, cbs := range bad {
		for _, cb := range cbs {
			if code := sub(h, dev, cb); code != 412 {
				t.Errorf("%s from %s: %d, want 412", cb, dev, code)
			}
		}
	}
	for dev, cb := range map[netip.Addr]string{devA: "http://192.0.2.10:49152/ev", dev6A: "http://[2001:db8:1::10]:49152/ev"} {
		if code := sub(h, dev, cb); code != 200 {
			t.Fatalf("control %s: %d", cb, code)
		}
		select {
		case got := <-sent:
			if u, err := url.Parse(got); err != nil || u.User != nil || u.Hostname() != dev.String() {
				t.Errorf("sent to %q", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no event for %s", dev)
		}
	}
	select {
	case got := <-sent:
		t.Errorf("an event went to %q", got)
	case <-time.After(100 * time.Millisecond):
	}
}

// SSDP: a search for the IGD, or ssdp:all, is answered with the location; another target, or a
// malformed search, isn't; IGD:2 answers IGD:1's search too.
func TestSSDP(t *testing.T) {
	c := Config{Version: IGD2, UUID: "u1"}
	search := func(st string) []byte {
		return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + st + "\r\n\r\n")
	}
	loc := "http://192.0.2.1:5000/rootDesc.xml"
	if got := c.Answer(search(urnIGD+"1"), loc); len(got) != 1 || !strings.Contains(string(got[0]), "LOCATION: "+loc) || !strings.Contains(string(got[0]), "USN: uuid:u1::"+urnIGD+"1") {
		t.Errorf("IGD:1 search: %q", got)
	}
	if got := c.Answer(search("ssdp:all"), loc); len(got) != len(c.targets()) {
		t.Errorf("ssdp:all: %d answers", len(got))
	}
	if got := c.Answer(search("urn:schemas-upnp-org:device:MediaServer:1"), loc); len(got) != 0 {
		t.Errorf("another target: %q", got)
	}
	if got := c.Answer([]byte("NOTIFY * HTTP/1.1\r\nST: ssdp:all\r\n\r\n"), loc); len(got) != 0 {
		t.Errorf("not a search: %q", got)
	}
	if got := (Config{Version: Off}).Answer(search("ssdp:all"), loc); len(got) != 0 {
		t.Errorf("off: %q", got)
	}
	if n := c.Notify(false, "", "239.255.255.250:1900"); len(n) == 0 || !strings.Contains(string(n[0]), "ssdp:byebye") {
		t.Errorf("byebye %q", n)
	}
}

// A pinhole that only expires frees its UniqueID. The expected number of IDs held is the
// number of live pinholes, read from the table, not from the handler.
func TestPinholeIDsFreedOnExpiry(t *testing.T) {
	h, m := rig(t, IGD2, true, false)
	for _, dev := range []netip.Addr{dev6A, netip.MustParseAddr("2001:db8:1::10").Next()} {
		for i := 0; i < 3; i++ {
			port := strconv.Itoa(9000 + i)
			if code, out := soap(t, h, dev, pathIPv6FC, urnIPv6FC, "AddPinhole", "RemoteHost", "", "RemotePort", "0", "InternalClient", dev.String(), "InternalPort", port, "Protocol", "6", "LeaseTime", "120"); code != 200 {
				t.Fatalf("add %s %s: %d %v", dev, port, code, out)
			}
		}
	}
	if len(h.pinholes) != 6 {
		t.Fatalf("control: %d IDs held for 6 live pinholes", len(h.pinholes))
	}
	m.mu.Lock()
	m.now = t0.Add(10 * time.Minute)
	m.t.Expire(m.now, nil)
	m.mu.Unlock()
	if code, out := soap(t, h, dev6A, pathIPv6FC, urnIPv6FC, "AddPinhole", "RemoteHost", "", "RemotePort", "0", "InternalClient", dev6A.String(), "InternalPort", "9100", "Protocol", "6", "LeaseTime", "120"); code != 200 {
		t.Fatalf("add after expiry: %d %v", code, out)
	}
	if len(h.pinholes) != 1 {
		t.Errorf("%d IDs held after the other 6 pinholes expired, want 1", len(h.pinholes))
	}
}

// With every ID in use by a live pinhole, AddPinhole answers with the "no space" fault and does not
// hang on the handler's lock.
func TestPinholeIDsFullDoesNotHang(t *testing.T) {
	h, m := rig(t, IGD2, true, false)
	// 65,535 live pinholes held by one device, put straight into the table and the handler.
	m.mu.Lock()
	for i := 1; i <= 65535; i++ {
		mp := &table.Mapping{Proto: "tcp", Internal: dev6B, InternalPort: uint16(i), ExternalPort: uint16(i), Expires: t0.Add(time.Hour)}
		m.t.Mappings[mp.Key()] = mp
		if h.pinholes == nil {
			h.pinholes = map[uint16]pinhole{}
		}
		h.pinholes[uint16(i)] = pinhole{key: mp.Key(), dev: dev6B}
	}
	m.mu.Unlock()
	done := make(chan bool)
	go func() {
		extra := table.Mapping{Proto: "tcp", Internal: dev6A, InternalPort: 9100, ExternalPort: 9100}
		_, ok := h.pinholeID(extra, dev6A)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Error("an ID was handed out with every ID in use")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AddPinhole hangs when every UniqueID is in use")
	}
}
