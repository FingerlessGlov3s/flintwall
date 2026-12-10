package ppp

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/ipfam"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/wan"
)

// The DNS servers IPCP gives are held to the checks a DHCP lease's servers get. The
// control is an ordinary server, which becomes a dynamic forwarder beside the refused one. IPCP is
// IPv4 only; the same checks for an IPv6 address are in the wan package's test.
func TestIPCPDNSServersAreChecked(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, dns1 string
		kept       bool
	}{
		{"an ordinary server (control)", "203.0.113.53", true},
		{"loopback", "127.0.0.1", false},
		{"the box's own LAN address", "192.0.2.1", false},
		{"the session's own address", "198.51.100.7", false},
		{"multicast", "224.0.0.251", false},
		{"link-local", "169.254.1.1", false},
		{"broadcast", "255.255.255.255", false},
		{"unspecified", "0.0.0.0", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := schema.EmptyConfig().Edit()
			pp := schema.NewRow("01HZZZZZZZZZZZZZZZZZZZZ001", "")
			for k, v := range map[string]any{"name": "pppoe-out1", "interface": "eth1", "user": "u", "use-peer-dns": "yes"} {
				f := reg.Object(pschema.PPPoEPath).Field(k)
				if f == nil {
					t.Fatalf("no field %s", k)
				}
				nv, err := f.Type.Normalize(v)
				if err != nil {
					t.Fatal(err)
				}
				pp = pp.With(k, nv)
			}
			b.Put(pschema.PPPoEPath, pp)
			ad := schema.NewRow("01HZZZZZZZZZZZZZZZZZZZZ002", "")
			for k, v := range map[string]any{"address": "192.0.2.1/24", "interface": "eth2"} {
				nv, err := reg.Object("/ip/address").Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatal(err)
				}
				ad = ad.With(k, nv)
			}
			b.Put("/ip/address", ad)
			cfg := b.Done()
			log := slog.New(slog.DiscardHandler)
			rt := wan.New(reg, log, time.Now)
			s := &Subsystem{o: Options{Log: log}, rt: rt, clients: map[string]*client{}, ctx: context.Background()}
			rec := s.rec.client("01HZZZZZZZZZZZZZZZZZZZZ001", "pppoe-out1")
			rec.Current = &Session{Started: time.Now()}
			rec.Env = map[string]string{"IPLOCAL": "198.51.100.7", "IPREMOTE": "198.51.100.1", "DNS1": c.dns1, "DNS2": "203.0.113.54"}
			s.clients["01HZZZZZZZZZZZZZZZZZZZZ001"] = &client{spec: Spec{ID: "01HZZZZZZZZZZZZZZZZZZZZ001", Name: "pppoe-out1"}, att: &Attempt{IPCP: "opened"}}
			rt.Add(s)
			layer := rt.Layer(cfg, nil, true)
			var got []string
			for k, r := range layer.Rows {
				if k.Path == DNSServerPath {
					got = append(got, r.Get("address").Str())
				}
			}
			has := strings.Contains(strings.Join(got, ","), c.dns1)
			if has != c.kept {
				t.Errorf("forwarders %v: %s kept=%v, want %v", got, c.dns1, has, c.kept)
			}
			if !strings.Contains(strings.Join(got, ","), "203.0.113.54") {
				t.Errorf("the ordinary second server went with the first: %v", got)
			}
			s.mu.Lock()
			why := s.dnsRefused["01HZZZZZZZZZZZZZZZZZZZZ001"]
			s.mu.Unlock()
			if !c.kept && c.dns1 != "0.0.0.0" && len(why) != 1 {
				t.Errorf("status says %v, want the one refusal", why)
			}
			if c.kept && len(why) != 0 {
				t.Errorf("status refuses %v", why)
			}
		})
	}
}

// LIVEADDR-READERS-1: the box's own addresses, which a server is checked against, are not a pool row's
// host part (::1/64 is not an address the box has until the delegation arrives). Static rows of both
// families and a disabled row are the controls.
func TestOwnAddressesLeaveOutAPoolRowsHostPart(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	put := func(id string, f map[string]any) {
		path := ipfam.AddressPathFor(f["address"].(string))
		r := schema.NewRow(id, "")
		for k, v := range f {
			nv, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			r = r.With(k, nv)
		}
		b.Put(path, r)
	}
	put("01HZZZZZZZZZZZZZZZZZZZZ011", map[string]any{"address": "192.0.2.1/24", "interface": "eth2"})
	put("01HZZZZZZZZZZZZZZZZZZZZ012", map[string]any{"address": "2001:db8:5::1/64", "interface": "eth2"})
	put("01HZZZZZZZZZZZZZZZZZZZZ013", map[string]any{"address": "::1/64", "interface": "eth3", "from-pool": "delegated"})
	put("01HZZZZZZZZZZZZZZZZZZZZ014", map[string]any{"address": "198.51.100.1/24", "interface": "eth4", "disabled": true})
	got := map[string]bool{}
	for _, p := range configAddresses(&wan.Build{Config: b.Done()}) {
		got[p.String()] = true
	}
	for _, want := range []string{"192.0.2.1/24", "2001:db8:5::1/64"} {
		if !got[want] {
			t.Errorf("the static address %s is not among the box's own: %v", want, got)
		}
	}
	for _, not := range []string{"::1/64", "198.51.100.1/24"} {
		if got[not] {
			t.Errorf("%s is among the box's own addresses", not)
		}
	}
}
