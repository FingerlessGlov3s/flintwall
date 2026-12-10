package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/ddns/engine"
	"flintwall.org/flintwall/internal/certs/dnsupdate"
	"flintwall.org/flintwall/internal/certs/dnsupdate/dnstest"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

var both = engine.Update{Hostname: "home.example.net", V4: addrs("192.0.2.1", "192.0.2.2"), V6: addrs("2001:db8::1"), Touch4: true, Touch6: true}

// T-DDNS-2's logic: a dyndns2 server answering each code gets the documented outcome, and the
// request carries the name, the address, basic auth and a user agent.
func TestDynDNS2Codes(t *testing.T) {
	var answer string
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	d := DynDNS2{URL: srv.URL + "/nic/update", Username: "user", Password: "pass", AllowHTTP: true, Client: srv.Client()}
	for code, want := range map[string]engine.Outcome{"good 192.0.2.1": engine.OK, "nochg 192.0.2.1": engine.OK, "badauth": engine.Fatal,
		"nohost": engine.Fatal, "notfqdn": engine.Fatal, "abuse": engine.Fatal, "911": engine.Retry, "dnserr": engine.Retry,
		"badagent": engine.Fatal, "something else": engine.Retry, "": engine.Retry} {
		answer = code
		if r := d.Send(context.Background(), both); r.Outcome != want {
			t.Errorf("%q: %v (%s), want %v", code, r.Outcome, r.Message, want)
		}
	}
	answer = "good"
	r := d.Send(context.Background(), both)
	q := got.URL.Query()
	if got.URL.Path != "/nic/update" || q.Get("hostname") != "home.example.net" || q.Get("myip") != "192.0.2.1" {
		t.Fatalf("query %v", got.URL)
	}
	if u, p, ok := got.BasicAuth(); !ok || u != "user" || p != "pass" || got.UserAgent() != UserAgent {
		t.Fatalf("auth %v %v", got.Header, ok)
	}
	if !reflect.DeepEqual(r.Dropped, addrs("192.0.2.2", "2001:db8::1")) {
		t.Fatalf("dropped %v", r.Dropped)
	}
}

// The three ways of sending addresses, and what each drops.
func TestDynDNS2MyIP(t *testing.T) {
	for form, want := range map[string][3]string{"first": {"192.0.2.1", "", "192.0.2.2,2001:db8::1"},
		"comma": {"192.0.2.1,192.0.2.2,2001:db8::1", "", ""}, "separate": {"192.0.2.1", "2001:db8::1", "192.0.2.2"}} {
		q, dropped := DynDNS2{MyIP: form}.Query(both)
		var ds []string
		for _, d := range dropped {
			ds = append(ds, d.String())
		}
		if q.Get("myip") != want[0] || q.Get("myipv6") != want[1] || strings.Join(ds, ",") != want[2] {
			t.Errorf("%s: %v dropped %v", form, q, ds)
		}
	}
	// IPv6 alone goes in myip with first.
	q, _ := DynDNS2{}.Query(engine.Update{Hostname: "h", V6: addrs("2001:db8::1"), Touch6: true})
	if q.Get("myip") != "2001:db8::1" {
		t.Fatalf("%v", q)
	}
}

// A 401 stops; a redirect isn't followed, so credentials don't go elsewhere; plain HTTP is refused
// unless allowed, with an allowed one as the control.
func TestDynDNS2Refusals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	d := DynDNS2{URL: srv.URL + "/nic/update", AllowHTTP: true, Client: BoundClient(netip.Addr{}, netip.Addr{})}
	if r := d.Send(context.Background(), both); r.Outcome != engine.Fatal {
		t.Fatalf("401: %+v", r)
	}
	d.URL = srv.URL + "/moved"
	if r := d.Send(context.Background(), both); r.Outcome != engine.Retry || !strings.Contains(r.Message, "302") {
		t.Fatalf("redirect: %+v", r)
	}
	d.AllowHTTP = false
	if r := d.Send(context.Background(), both); r.Outcome != engine.Fatal || !strings.Contains(r.Message, "plain HTTP") {
		t.Fatalf("plain http: %+v", r)
	}
}

// The bound client leaves from the local address of the family it reaches.
func TestBoundClient(t *testing.T) {
	var from string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { from, _, _ = net.SplitHostPort(r.RemoteAddr) }))
	defer srv.Close()
	c := BoundClient(netip.MustParseAddr("127.0.0.2"), netip.Addr{})
	if _, err := c.Get(srv.URL); err != nil {
		t.Skipf("can't bind 127.0.0.2 here: %v", err)
	}
	if from != "127.0.0.2" {
		t.Fatalf("from %s", from)
	}
}

// The generic form: each placeholder escaped for where it lands, so a hostname can't break out of
// a JSON string or a query, and a header can't gain a line.
func TestFormEscaping(t *testing.T) {
	u := engine.Update{Hostname: `a"b&c=d`, V4: addrs("192.0.2.1"), V6: addrs("2001:db8::1", "2001:db8::2")}
	f := Form{URL: "https://api.example.net/update?name={hostname}&v6={ipv6}", Method: "PUT", ContentType: "application/json",
		Body: `{"name":"{hostname}","ip":"{ip}","key":"{password}"}`, Password: `p"w`, Headers: []string{"Authorization: Bearer {password}"}}
	req, err := f.Request(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	if q := req.URL.Query(); q.Get("name") != `a"b&c=d` || q.Get("v6") != "2001:db8::1,2001:db8::2" || len(q) != 2 {
		t.Fatalf("query %v", req.URL.RawQuery)
	}
	b, _ := io.ReadAll(req.Body)
	var body map[string]string
	if err := json.Unmarshal(b, &body); err != nil || body["name"] != `a"b&c=d` || body["ip"] != "192.0.2.1,2001:db8::1,2001:db8::2" || body["key"] != `p"w` {
		t.Fatalf("body %s: %v", b, err)
	}
	if req.Method != "PUT" || req.Header.Get("Authorization") != `Bearer p"w` || req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", req.Header)
	}
	f.ContentType, f.Body = "application/x-www-form-urlencoded", "host={hostname}&ip={ipv4}"
	req, _ = f.Request(context.Background(), u)
	b, _ = io.ReadAll(req.Body)
	if string(b) != "host=a%22b%26c%3Dd&ip=192.0.2.1" {
		t.Fatalf("form body %s", b)
	}
	f.Password = "x\r\nX-Injected: 1"
	if _, err := f.Request(context.Background(), u); err == nil {
		t.Fatal("a header with a line break")
	}
	f.Password = "fine"
	f.URL = "https://api.example.net/{secret}"
	if _, err := f.Request(context.Background(), u); err == nil {
		t.Fatal("an unknown placeholder")
	}
}

// Success by status and text; 401 and 403 stop by default, other failures back off, and a listed
// fatal status stops.
func TestFormOutcomes(t *testing.T) {
	status, text := 200, "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, text)
	}))
	defer srv.Close()
	f := Form{URL: srv.URL + "/?ip={ipv4}", AllowHTTP: true, Client: srv.Client()}
	u := engine.Update{Hostname: "h", V4: addrs("192.0.2.1")}
	for _, c := range []struct {
		status    int
		text, ok  string
		succ, fat []int
		want      engine.Outcome
	}{{200, "ok", "", nil, nil, engine.OK}, {204, "", "", nil, nil, engine.OK}, {200, "error", "ok", nil, nil, engine.Retry},
		{200, "all ok", "ok", nil, nil, engine.OK}, {401, "", "", nil, nil, engine.Fatal}, {403, "", "", nil, nil, engine.Fatal},
		{500, "", "", nil, nil, engine.Retry}, {404, "", "", nil, []int{404}, engine.Fatal}, {201, "", "", []int{200}, nil, engine.Retry}} {
		status, text = c.status, c.text
		f.SuccessText, f.SuccessStatus, f.FatalStatus = c.ok, c.succ, c.fat
		if r := f.Send(context.Background(), u); r.Outcome != c.want {
			t.Errorf("%+v: %v %s", c, r.Outcome, r.Message)
		}
	}
}

// RFC 2136 to a test server, on both families: the sets are replaced; a wrong key stops, with the
// right key as the control; SERVFAIL and no answer back off.
func TestRFC2136(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			srv, err := dnstest.Start(network, "example.net", "k", key)
			if err != nil {
				t.Skip(err)
			}
			defer srv.Close()
			r := RFC2136{TTL: 60, Server: dnsupdate.Server{Addr: srv.Addr(), Zone: "example.net", KeyName: "k", Algorithm: "hmac-sha512", Secret: key, Timeout: time.Second}}
			if res := r.Send(context.Background(), both); res.Outcome != engine.OK {
				t.Fatalf("%+v", res)
			}
			if got := srv.Addrs("home.example.net"); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}) {
				t.Fatalf("zone %v", got)
			}
			// Only IPv6 touched: the A set stays.
			if res := r.Send(context.Background(), engine.Update{Hostname: "home.example.net", Touch6: true, V6: addrs("2001:db8::2")}); res.Outcome != engine.OK {
				t.Fatalf("%+v", res)
			}
			if got := srv.Addrs("home.example.net"); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::2"}) {
				t.Fatalf("zone %v", got)
			}
			got, err := Authoritative{Server: srv.Addr()}.Lookup(context.Background(), "home.example.net")
			if err != nil || len(got) != 3 {
				t.Fatalf("lookup %v %v", got, err)
			}
			bad := r
			bad.Server.Secret = []byte("another key altogether, 32 bytes")
			if res := bad.Send(context.Background(), both); res.Outcome != engine.Fatal {
				t.Fatalf("wrong key: %+v", res)
			}
			srv.SetRcode(2)
			if res := r.Send(context.Background(), both); res.Outcome != engine.Retry {
				t.Fatalf("SERVFAIL: %+v", res)
			}
			srv.SetRcode(5)
			if res := r.Send(context.Background(), both); res.Outcome != engine.Fatal {
				t.Fatalf("REFUSED: %+v", res)
			}
		})
	}
	closed, _ := dnstest.Start("udp4", "example.net", "k", key)
	addr := closed.Addr()
	closed.Close()
	r := RFC2136{TTL: 60, Server: dnsupdate.Server{Addr: addr, Zone: "example.net", KeyName: "k", Algorithm: "hmac-sha256", Secret: key, Timeout: 300 * time.Millisecond}}
	if res := r.Send(context.Background(), both); res.Outcome != engine.Retry {
		t.Fatalf("no server: %+v", res)
	}
}

type fakeResolver struct {
	ns   map[string][]*net.NS
	addr map[string][]netip.Addr
}

func (f fakeResolver) LookupNS(_ context.Context, n string) ([]*net.NS, error) {
	if ns, ok := f.ns[n]; ok {
		return ns, nil
	}
	return nil, errors.New("no NS")
}

func (f fakeResolver) LookupNetIP(_ context.Context, _, h string) ([]netip.Addr, error) {
	return f.addr[h], nil
}

// The authoritative servers are found from the name up, and asked directly.
func TestAuthoritativeWalk(t *testing.T) {
	srv, err := dnstest.Start("udp4", "example.net", "k", []byte("k"))
	if err != nil {
		t.Skip(err)
	}
	defer srv.Close()
	srv.Put(dnstest.Record{Name: "home.dyn.example.net", Type: 28, TTL: 60, Data: netip.MustParseAddr("2001:db8::7").AsSlice()})
	res := fakeResolver{ns: map[string][]*net.NS{"example.net": {{Host: "ns1.example.net."}}}, addr: map[string][]netip.Addr{"ns1.example.net": {srv.Addr().Addr()}}}
	got, err := Authoritative{Resolver: res, Port: srv.Addr().Port()}.Lookup(context.Background(), "home.dyn.example.net")
	if err != nil || len(got) != 1 || got[0].String() != "2001:db8::7" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := (Authoritative{Resolver: fakeResolver{}}).Lookup(context.Background(), "home.dyn.example.net"); err == nil {
		t.Fatal("no NS anywhere found something")
	}
}

// The web source: the first address of the asked family in the answer, whatever is around it,
// asked over that family alone.
func TestWeb(t *testing.T) {
	for body, want := range map[string][2]string{
		"198.51.100.7\n": {"198.51.100.7", ""},
		"<html>Current IP Address: 198.51.100.7</html>":    {"198.51.100.7", ""},
		`{"ip":"2001:db8::7"}`:                             {"", "2001:db8::7"},
		"Your address is 2001:db8:1::. Thanks":             {"", "2001:db8:1::"},
		"v4 203.0.113.9, v6 2001:db8::9, version 1.2.3.4a": {"203.0.113.9", "2001:db8::9"},
		"nothing here": {"", ""},
	} {
		for i, v6 := range []bool{false, true} {
			a, ok := FindAddress(body, v6)
			if want[i] == "" && ok || want[i] != "" && a.String() != want[i] {
				t.Errorf("%q v6=%v: %s %v", body, v6, a, ok)
			}
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		io.WriteString(w, "you are "+host)
	}))
	defer srv.Close()
	a, err := AskAddress(context.Background(), srv.URL, netip.Addr{}, false)
	if err != nil || a.String() != "127.0.0.1" {
		t.Fatalf("%s %v", a, err)
	}
	// The server listens on IPv4 alone, so over IPv6 it can't be reached: the family is forced.
	if a, err := AskAddress(context.Background(), strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), netip.Addr{}, true); err == nil {
		t.Fatalf("over IPv6 to an IPv4 server: %s", a)
	}
}

// A secret expanded into the URL (a token style provider) must not reach the result's
// message when the request fails. The control: the message still says what failed. IPv4 and IPv6
// update addresses, a failing transport, a parse error and a server that echoes the request.
func TestFormErrorsDoNotLeakTheSecret(t *testing.T) {
	const secret = "tok3n/SECRET+value"
	boom := errors.New("connect: connection refused")
	failing := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, boom })}
	for _, u := range []engine.Update{
		{Hostname: "h", V4: addrs("192.0.2.1")},
		{Hostname: "h", V6: addrs("2001:db8::1")},
	} {
		f := Form{URL: "https://ddns.example.net/u?token={password}&u={username}&ip={ip}", Username: "me", Password: secret, Client: failing}
		r := f.Send(context.Background(), u)
		if r.Outcome != engine.Retry || !strings.Contains(r.Message, "no answer") || !strings.Contains(r.Message, "connection refused") {
			t.Fatalf("control: %v %q", r.Outcome, r.Message)
		}
		for _, bad := range []string{secret, url.QueryEscape(secret), "SECRET", "ddns.example.net/u?token"} {
			if strings.Contains(r.Message, bad) {
				t.Errorf("the message has %q: %s", bad, r.Message)
			}
		}
	}
	// A body that echoes the request back.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		io.WriteString(w, "bad request "+r.URL.RawQuery)
	}))
	defer srv.Close()
	f := Form{URL: srv.URL + "/u?token={password}", Password: secret, AllowHTTP: true, Client: srv.Client()}
	r := f.Send(context.Background(), engine.Update{Hostname: "h", V4: addrs("192.0.2.1")})
	if !strings.Contains(r.Message, "HTTP 500") || strings.Contains(r.Message, "SECRET") || strings.Contains(r.Message, "SECRET") {
		t.Errorf("echoed: %q", r.Message)
	}
	// A URL that doesn't parse: the parse error quotes the URL.
	f = Form{URL: "https://ddns.example.net/%zz?token={password}", Password: secret}
	r = f.Send(context.Background(), engine.Update{Hostname: "h", V4: addrs("192.0.2.1")})
	if r.Outcome != engine.Fatal || strings.Contains(r.Message, "SECRET") || strings.Contains(r.Message, "token=") {
		t.Errorf("unparsable: %v %q", r.Outcome, r.Message)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
