//go:build linux

package nettest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDNSTransport is T-DNS-27 (the service-options round): the resolver's do-ip4, do-ip6, do-udp and
// do-tcp, read with dig as a client on both families and both transports, never from the config. Each
// switch off closes what it names and nothing else, and the same question over what stays open is the
// control; with all four on, every combination answers.
func TestDNSTransport(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	ask := func(f family, tcp bool) answer {
		var opts []string
		if tcp {
			opts = append(opts, "+tcp")
		}
		return dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A", opts...)
	}
	check := func(step string, open map[string]bool) {
		t.Helper()
		l.control(t, "flush_zone", ".")
		for _, f := range fams {
			for _, tcp := range []bool{false, true} {
				name := f.name + "/udp"
				if tcp {
					name = f.name + "/tcp"
				}
				got := ask(f, tcp)
				if open[name] && (got.status != "NOERROR" || !got.has("192.0.2.80")) {
					t.Errorf("%s: %s should answer: %q %v\n%s", step, name, got.status, got.records, got.raw)
				}
				if !open[name] && got.status != "" {
					t.Errorf("%s: %s should not answer: %q %v", step, name, got.status, got.records)
				}
			}
		}
	}
	all := map[string]bool{"ipv4/udp": true, "ipv4/tcp": true, "ipv6/udp": true, "ipv6/tcp": true}
	check("defaults", all)
	// do-ip6=no closes IPv6 to clients, and unbound's upstream is IPv4 here, so IPv4 still answers.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"do-ip6": false})
	x.apply()
	check("do-ip6=no", map[string]bool{"ipv4/udp": true, "ipv4/tcp": true})
	if got := strings.TrimSpace(l.control(t, "get_option", "do-ip6")); got != "no" {
		t.Errorf("unbound's do-ip6 is %q", got)
	}
	// do-ip4=no, with do-ip6 back on, closes IPv4 to clients; asking upstream has to be over IPv6.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"do-ip6": nil, "do-ip4": false, "servers": []string{l.up.addr6}})
	x.apply()
	check("do-ip4=no", map[string]bool{"ipv6/udp": true, "ipv6/tcp": true})
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"do-ip4": nil, "servers": []string{l.up.addr4}})
	x.apply()
	check("both back", all)
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"do-tcp": false})
	x.apply()
	check("do-tcp=no", map[string]bool{"ipv4/udp": true, "ipv6/udp": true})
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"do-tcp": nil, "do-udp": false})
	x.apply()
	check("do-udp=no", map[string]bool{"ipv4/tcp": true, "ipv6/tcp": true})
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"do-udp": nil})
	x.apply()
	check("all back", all)
	// The refusals the schema makes, each with the box left as it was.
	for _, bad := range []obj{{"do-ip4": false, "do-ip6": false}, {"do-udp": false, "do-tcp": false}} {
		x = l.b.Begin()
		x.Set("/ip/dns", "", bad)
		if r := x.CommitRaw(); r.Status != "rejected" {
			t.Errorf("%v: %s\n%s", bad, r.Status, r)
		}
		x.Discard()
	}
	check("after the refusals", all)
}

// TestDNS64 is T-DNS-28: with dns64-prefix, a name that has only an A record gets a synthesised AAAA
// under the prefix, over IPv4 and over IPv6 to the client, and a name that has an AAAA keeps its own.
// The controls are the same questions with no prefix, which answer no AAAA for the A-only name, and the
// A query, which dns64 doesn't touch.
func TestDNS64(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	synth := "2001:db8:64::c000:251" // 192.0.2.81, which x.ads.example.com has and no AAAA
	for _, f := range fams {
		got := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "AAAA")
		if got.status != "NOERROR" || len(got.records) != 0 {
			t.Errorf("no prefix, over %s: an AAAA for an A-only name: %q %v", f.name, got.status, got.records)
		}
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dns64-prefix": "2001:db8:64::/96"})
	x.apply()
	l.control(t, "flush_zone", ".")
	if got := strings.TrimSpace(l.control(t, "get_option", "module-config")); !strings.Contains(got, "dns64") {
		t.Errorf("module-config is %q", got)
	}
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "AAAA"); got.status != "NOERROR" || !got.has(synth) {
			t.Errorf("over %s: %q %v, want %s\n%s", f.name, got.status, got.records, synth, got.raw)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "AAAA"); got.status != "NOERROR" || !got.has("2001:db8::80") || len(got.records) != 1 {
			t.Errorf("a name with its own AAAA over %s: %q %v", f.name, got.status, got.records)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "A"); got.status != "NOERROR" || !got.has("192.0.2.81") {
			t.Errorf("the A query over %s: %q %v", f.name, got.status, got.records)
		}
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"dns64-prefix": nil})
	x.apply()
	l.control(t, "flush_zone", ".")
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "AAAA"); len(got.records) != 0 {
			t.Errorf("prefix removed, over %s still synthesises: %v", f.name, got.records)
		}
	}
}

// TestDNSCustomConfig is T-DNS-29: custom-server and custom-toplevel are written as they are. A
// stub-zone clause in custom-toplevel is listed by unbound, and a line in custom-server undoes a
// hardening default, which is why the commit asks for an acknowledgement of W-DNS-18; the same
// commit without the text asks for nothing. Text unbound's own check refuses fails the commit and
// leaves the box as it was.
func TestDNSCustomConfig(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"verbosity": 2})
	if r := x.CommitRaw(); r.Status != "applied" || reportHas(r, "W-DNS-18") {
		t.Fatalf("an ordinary change: %s\n%s", r.Status, r)
	}
	if got := strings.TrimSpace(l.control(t, "get_option", "harden-glue")); got != "yes" {
		t.Fatalf("harden-glue starts as %q", got)
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"custom-server": "harden-glue: no", "custom-toplevel": "stub-zone:\n\tname: \"stub.example.\"\n\tstub-addr: 192.0.2.250\n"})
	r := x.CommitRaw()
	if r.Status != "needs-ack" || !reportHas(r, "W-DNS-18") {
		t.Fatalf("with custom text and no acknowledgement: %s\n%s", r.Status, r)
	}
	r = x.CommitRaw("W-DNS-18")
	if r.Status != "applied" {
		t.Fatalf("acknowledged: %s\n%s", r.Status, r)
	}
	if got := strings.TrimSpace(l.control(t, "get_option", "harden-glue")); got != "no" {
		t.Errorf("custom-server's harden-glue: no left unbound's harden-glue %q", got)
	}
	if got := l.control(t, "list_stubs"); !strings.Contains(got, "stub.example.") || !strings.Contains(got, "192.0.2.250") {
		t.Errorf("custom-toplevel's stub-zone isn't listed:\n%s", got)
	}
	// Unbound still answers with it in.
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); !got.has("192.0.2.80") {
		t.Errorf("unbound with custom text doesn't answer: %v", got.records)
	}
	// Text that unbound's own check refuses fails the commit, and what ran stays.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"custom-server": "no-such-option: yes"})
	if r := x.commitAcked(); r.Status == "applied" || r.Status == "no-change" {
		t.Errorf("a line unbound doesn't know applied: %s", r.Status)
	}
	x.Discard()
	if got := dig(t, l.lan.ns, l.lan.gw6, "www.example.com", "A"); !got.has("192.0.2.80") {
		t.Errorf("after the refused text, unbound doesn't answer on IPv6: %v", got.records)
	}
	// Taken out, the hardening default is back, and the stub is gone.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"custom-server": nil, "custom-toplevel": nil})
	x.apply()
	if got := strings.TrimSpace(l.control(t, "get_option", "harden-glue")); got != "yes" {
		t.Errorf("custom text removed: harden-glue %q", got)
	}
	if got := l.control(t, "list_stubs"); strings.Contains(got, "stub.example.") {
		t.Errorf("custom text removed, the stub is still listed:\n%s", got)
	}
}

// TestDNSCustomIsRestricted is T-DNS-32: what the resolver's custom text may hold, and who it is
// checked as. The directives that reach outside the resolver, and a clause header in custom-server,
// are refused at commit; the same clause in custom-toplevel and an ordinary option are the controls.
// unbound-checkconf runs as the resolver's account, so a file the text names is read only if that
// account can read it: a zone file in a directory only root enters is refused by the check, and the
// same file in a directory the account can enter passes (a dry run, so unbound itself never loads
// it). The refusal is the schema's and the check's, so the families do not change it; the zone file
// holds an A and an AAAA record so both parse.
func TestDNSCustomIsRestricted(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	for name, c := range map[string]struct {
		set  obj
		code string
	}{
		"include in the server clause":     {obj{"custom-server": "include: /etc/hostname"}, "E-DNS-28"},
		"include on a line with another":   {obj{"custom-server": "verbosity: 1 include: /etc/hostname"}, "E-DNS-28"},
		"chroot":                           {obj{"custom-server": "chroot: \"/\""}, "E-DNS-28"},
		"module-config":                    {obj{"custom-server": "module-config: \"iterator\""}, "E-DNS-28"},
		"control-interface in a clause":    {obj{"custom-toplevel": "remote-control:\n\tcontrol-enable: yes\n\tcontrol-interface: 192.0.2.1\n"}, "E-DNS-28"},
		"include-toplevel at the top":      {obj{"custom-toplevel": "include-toplevel: \"/etc/hostname\"\n"}, "E-DNS-28"},
		"a clause header in custom-server": {obj{"custom-server": "stub-zone:\n\tname: \"stub.example.\"\n"}, "E-DNS-29"},
	} {
		x = l.b.Begin()
		x.Set("/ip/dns", "", c.set)
		r := x.CommitRaw("W-DNS-18")
		if r.Status == "applied" || !reportHas(r, c.code) {
			t.Errorf("%s: status %s, want %s\n%s", name, r.Status, c.code, r)
		}
		x.Discard()
	}
	// The controls: the same clause in custom-toplevel, and an ordinary option in custom-server.
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"custom-server": "harden-glue: no", "custom-toplevel": "stub-zone:\n\tname: \"stub.example.\"\n\tstub-addr: 2001:db8::250\n"})
	if r := x.CommitRaw("W-DNS-18"); r.Status != "applied" {
		t.Fatalf("control: %s\n%s", r.Status, r)
	}
	if got := l.control(t, "list_stubs"); !strings.Contains(got, "stub.example.") || !strings.Contains(got, "2001:db8::250") {
		t.Errorf("the IPv6 stub isn't listed:\n%s", got)
	}

	// The check runs as the resolver's account. A zone file only root can read is refused by it, and
	// the same file anyone can read is not.
	zone := "own.example. 60 IN SOA ns.own.example. h.own.example. 1 3600 600 86400 60\nown.example. 60 IN NS ns.own.example.\nns.own.example. 60 IN A 192.0.2.9\nns.own.example. 60 IN AAAA 2001:db8::9\n"
	for _, c := range []struct {
		name         string
		dirMode, mod os.FileMode
		refused      bool
	}{{"a directory only root enters", 0o700, 0o600, true}, {"a directory and file anyone can read", 0o755, 0o644, false}} {
		dir, err := os.MkdirTemp("", "dnsraw")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		os.Chmod(dir, c.dirMode)
		file := filepath.Join(dir, "own.zone")
		if err := os.WriteFile(file, []byte(zone), c.mod); err != nil {
			t.Fatal(err)
		}
		x = l.b.Begin()
		x.Set("/ip/dns", "", obj{"custom-toplevel": "auth-zone:\n\tname: \"own.example.\"\n\tzonefile: \"" + file + "\"\n"})
		code, data := l.b.do("POST", "/rest/commit", x.id, obj{"dry-run": true, "acknowledge": []string{"W-DNS-18"}})
		body := string(data)
		x.Discard()
		if c.refused {
			if !strings.Contains(body, "unbound-checkconf refuses") || !strings.Contains(body, "cannot open zonefile") {
				t.Errorf("%s: the check read a file the resolver's account cannot (%d):\n%s", c.name, code, body)
			}
		} else if code != 200 || strings.Contains(body, "unbound-checkconf refuses") {
			t.Errorf("%s: the check refused a file the account can read (%d):\n%s", c.name, code, body)
		}
	}
}
