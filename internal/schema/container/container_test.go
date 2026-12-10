package container_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/container"
)

type m = map[string]any

type row struct {
	path, id string
	f        m
}

const (
	zoneID = "01J0000000000000000000Z0NE"
	netID  = "01J00000000000000000000NET"
	ctID   = "01J000000000000000000000CT"
	ct2ID  = "01J00000000000000000000CT2"
	dig    = container.SampleDigest
	imgRef = "registry.example.org/apps/tool:1.0@" + dig
)

func build(t *testing.T, rows []row) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		if o == nil {
			t.Fatalf("no object %s", r.path)
		}
		id := r.id
		if id == "" {
			id = fmt.Sprintf("01J00000000000000000000%03d", i)
		}
		rw := schema.NewRow(id, "")
		switch o.Kind {
		case schema.Singleton:
			rw = schema.NewRow(schema.SingletonID, "")
		case schema.Ordered:
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for name, v := range r.f {
			fd := o.Field(name)
			if fd == nil {
				t.Fatalf("%s has no field %s", r.path, name)
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := fd.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", r.path, name, v, err)
			}
			rw = rw.With(name, val)
		}
		b.Put(r.path, rw)
	}
	return b.Done()
}

func problems(t *testing.T, rows []row) []schema.Problem {
	t.Helper()
	reg, _ := all.Registry()
	cfg := build(t, rows)
	out := schema.ValidateRows(reg, cfg)
	// The rules across the config that are the container's own (pool-dataset's, which needs the running config).
	for _, p := range schema.ValidateConfig(reg, cfg, nil, "") {
		if strings.Contains(p.Code, "-CT-") {
			out = append(out, p)
		}
	}
	return out
}

// A pool-dataset the box now refuses is an error when it is being set and a warning when it is the
// standing value that the commit leaves alone, so the config is not shut out of every commit. Controls: an
// allowed value raises neither, and a value changed from one refused to another refused is still an error.
func TestStandingRefusedPoolIsAWarning(t *testing.T) {
	reg, _ := all.Registry()
	mk := func(pool string) *schema.Config {
		return build(t, plus(good(), row{path: "/container/settings", f: m{"disabled": true, "pool-dataset": pool}}))
	}
	codes := func(cfg, prev *schema.Config) []string {
		var out []string
		for _, p := range schema.ValidateConfig(reg, cfg, prev, "") {
			if p.Code == "E-CT-78" || p.Code == "W-CT-71" {
				out = append(out, p.Code)
			}
		}
		return out
	}
	bad, bad2, ok := mk("zroot/data"), mk("zroot/ROOT/x"), mk("zroot/data/container-x")
	if got := codes(bad, bad); !slices.Equal(got, []string{"W-CT-71"}) {
		t.Errorf("a standing refused value: %v", got)
	}
	if got := codes(bad, nil); !slices.Equal(got, []string{"E-CT-78"}) {
		t.Errorf("a refused value with no running config: %v", got)
	}
	if got := codes(bad2, bad); !slices.Equal(got, []string{"E-CT-78"}) {
		t.Errorf("a refused value set over another refused one: %v", got)
	}
	if got := codes(ok, bad); len(got) != 0 {
		t.Errorf("control: a move to an allowed place: %v", got)
	}
	if got := codes(ok, ok); len(got) != 0 {
		t.Errorf("control: an allowed standing value: %v", got)
	}
}

func has(ps []schema.Problem, code string) bool {
	return slices.ContainsFunc(ps, func(p schema.Problem) bool { return p.Code == code })
}

// good is a container on a network, on both families, with everything its rules ask for.
func good() []row {
	return []row{
		{path: "/interface/bridge", f: m{"name": "ctnet-apps"}},
		{path: "/ip/address", f: m{"address": "192.0.2.1/24", "interface": "ctnet-apps"}},
		{path: "/ipv6/address", f: m{"address": "2001:db8:1::1/64", "interface": "ctnet-apps"}},
		{path: "/firewall/zone", id: zoneID, f: m{"name": "APPS", "interfaces": []string{"ctnet-apps"}}},
		{path: "/firewall/policy", f: m{"from": zoneID, "to": "self"}},
		{path: "/ip/dns/access", f: m{"src-type": "zone", "zone": "APPS", "action": "allow"}},
		{path: "/container/registry", f: m{"name": "r", "host": "registry.example.org", "trusted-key": []string{container.PublicKey.Example().Str()}}},
		{path: "/container/image", f: m{"digest": dig, "reference": "registry.example.org/apps/tool:1.0"}},
		{path: "/container/network", id: netID, f: m{"name": "apps", "interface": "ctnet-apps"}},
		{path: "/container", id: ctID, f: m{"name": "web", "image": imgRef, "network": netID, "address": "192.0.2.10", "address6": "2001:db8:1::10"}},
		{path: "/container/mount", f: m{"container": ctID, "name": "data", "destination": "/data"}},
		{path: "/container/env", f: m{"container": ctID, "name": "MODE", "value": "prod"}},
	}
}

// index of each row in good().
const (
	iBridge = iota
	iAddr4
	iAddr6
	iZone
	iPolicy
	iDNS
	iReg
	iImage
	iNet
	iCT
	iMount
	iEnv
)

// with returns good() with one row's fields changed: nil deletes a field.
func with(i int, change m) []row {
	rows := good()
	f := m{}
	for k, v := range rows[i].f {
		f[k] = v
	}
	for k, v := range change {
		if v == nil {
			delete(f, k)
			continue
		}
		f[k] = v
	}
	rows[i].f = f
	return rows
}

func plus(rows []row, extra ...row) []row { return append(rows, extra...) }

func without(i int) []row {
	rows := good()
	return append(rows[:i], rows[i+1:]...)
}

func ctCodes(ps []schema.Problem) []string {
	var out []string
	for _, p := range ps {
		if strings.Contains(p.Code, "-CT-") {
			out = append(out, p.Code+" "+p.Message)
		}
	}
	return out
}

// The control for every rule below: a container network on both families raises nothing of its
// own but the warning that userns=auto never gives.
func TestGoodConfigHasNoContainerProblems(t *testing.T) {
	if got := ctCodes(problems(t, good())); len(got) > 0 {
		t.Fatalf("the near miss has %v", got)
	}
}

func TestEachRuleFiresAlone(t *testing.T) {
	cases := []struct {
		name string
		rows []row
		code string
	}{
		{"enabled on the OS pool with no quota", plus(good(), row{path: "/container/settings", f: m{"disabled": false}}), "W-CT-1"},
		{"pool-dataset the box's own state", plus(good(), row{path: "/container/settings", f: m{"pool-dataset": "zroot/data"}}), "E-CT-78"},
		{"pool-dataset the box's own state, component off", plus(good(), row{path: "/container/settings", f: m{"disabled": true, "pool-dataset": "zroot/ROOT/x"}}), "E-CT-78"},
		{"memory oversubscribed", plus(good(), row{path: "/container/settings", f: m{"disabled": false, "total-quota": "10G", "total-memory-max": "128M"}}), "W-CT-3"},
		{"digest not in the store", with(iCT, m{"image": "registry.example.org/apps/tool:1.0@sha256:" + strings.Repeat("ab", 32)}), "E-CT-10"},
		{"image row disabled", with(iImage, m{"disabled": true}), "E-CT-10"},
		{"network row disabled", with(iNet, m{"disabled": true}), "E-CT-25"},
		{"root with shared ids", with(iCT, m{"user": "0", "userns": "none"}), "E-CT-13"},
		{"root group with shared ids", with(iCT, m{"user": "1000:0", "userns": "none"}), "E-CT-13"},
		{"no group with shared ids", with(iCT, m{"user": "1000", "userns": "none"}), "E-CT-13"},
		{"system uid with shared ids", with(iCT, m{"user": "999:1000", "userns": "none"}), "E-CT-13"},
		{"addon uid with shared ids", with(iCT, m{"user": "2000:1000", "userns": "none"}), "E-CT-13"},
		{"addon gid with shared ids", with(iCT, m{"user": "1000:59999", "userns": "none"}), "E-CT-13"},
		{"system gid with shared ids", with(iCT, m{"user": "1000:1", "userns": "none"}), "E-CT-13"},
		{"refused capability", with(iCT, m{"capabilities": []string{"CAP_SYS_ADMIN"}}), "E-CT-14"},
		{"forced capability", with(iCT, m{"capabilities": []string{"CAP_SYS_ADMIN"}, "force-capability": true}), "W-CT-14"},
		{"unconfined", with(iCT, m{"seccomp": "unconfined"}), "E-CT-15"},
		{"network with no address", with(iCT, m{"address": nil, "address6": nil}), "E-CT-16"},
		{"address with no network", with(iCT, m{"network": nil}), "E-CT-16"},
		{"IPv4 outside the subnet", with(iCT, m{"address": "198.51.100.10"}), "E-CT-17"},
		{"IPv6 outside the prefix", with(iCT, m{"address6": "2001:db8:2::10"}), "E-CT-17"},
		{"IPv4 is the gateway", with(iCT, m{"address": "192.0.2.1"}), "E-CT-18"},
		{"IPv4 duplicate", plus(good(), row{path: "/container", id: ct2ID, f: m{"name": "db", "image": imgRef, "network": netID, "address": "192.0.2.10"}}), "E-CT-18"},
		{"IPv6 duplicate", plus(good(), row{path: "/container", id: ct2ID, f: m{"name": "db", "image": imgRef, "network": netID, "address6": "2001:db8:1::10"}}), "E-CT-18"},
		{"IPv6 host part duplicates a literal", plus(good(), row{path: "/container", id: ct2ID, f: m{"name": "db", "image": imgRef, "network": netID, "address6": "::10"}}), "E-CT-18"},
		{"memory above the total", plus(good(), row{path: "/container/settings", f: m{"total-memory-max": "128M"}}), "E-CT-19"},
		{"cpu above the total", plus(with(iCT, m{"cpu-max": "2"}), row{path: "/container/settings", f: m{"total-cpu-max": "1.5"}}), "E-CT-19"},
		{"auto update, no health", with(iCT, m{"update-policy": "auto"}), "E-CT-20"},
		{"memory-high at max", with(iCT, m{"memory-high": "256M"}), "E-CT-21"},
		{"memory-low above max", with(iCT, m{"memory-low": "512M"}), "E-CT-21"},
		{"nofile above hard", with(iCT, m{"nofile": 8192}), "E-CT-21"},
		{"sysctl off the list", with(iCT, m{"sysctl": []string{"net.ipv4.ip_forward=1"}}), "E-CT-22"},
		{"tcp probe with no port", with(iCT, m{"health-probe": "tcp"}), "E-CT-23"},
		{"tcp probe with no network", with(iCT, m{"health-probe": "tcp", "health-port": 80, "network": nil, "address": nil, "address6": nil}), "E-CT-23"},
		{"allow-root", with(iCT, m{"allow-root": true}), "W-CT-10"},
		{"NET_RAW", with(iCT, m{"capabilities": []string{"CAP_NET_RAW"}}), "W-CT-11"},
		{"writable root", with(iCT, m{"read-only-root": false}), "W-CT-12"},
		{"unlimited restarts", with(iCT, m{"restart-max": 0}), "W-CT-13"},
		{"no policy for the zone", without(iPolicy), "W-CT-15"},
		{"shared ids", with(iCT, m{"userns": "none"}), "W-CT-17"},
		{"a log ring past what auto counts", with(iCT, m{"log-buffer": 1000, "log-max-line": 65536}), "W-CT-18"},
		{"unlisted registry", with(iImage, m{"reference": "other.example.org/apps/tool:1.0"}), "E-CT-30"},
		{"outside the repository prefix", with(iReg, m{"repository-prefix": "infra/"}), "E-CT-30"},
		{"a string prefix is not a path prefix", with(iReg, m{"repository-prefix": "app"}), "E-CT-30"},
		{"mutable tag under auto", func() []row {
			r := with(iImage, m{"reference": "registry.example.org/apps/tool:latest"})
			r[iCT].f["update-policy"], r[iCT].f["health-command"] = "auto", []string{"/bin/true"}
			return r
		}(), "W-CT-30"},
		{"not a bridge", with(iNet, m{"interface": "eth9"}), "E-CT-40"},
		{"bridge in no zone", with(iZone, m{"interfaces": []string{"other"}}), "E-CT-41"},
		{"bridge with a port", plus(good(), row{path: "/interface/bridge/port", f: m{"interface": "eth1", "bridge": "ctnet-apps"}}), "E-CT-42"},
		{"forced physical port", plus(with(iNet, m{"force-physical-port": true}), row{path: "/interface/bridge/port", f: m{"interface": "eth1", "bridge": "ctnet-apps"}}), "W-CT-41"},
		{"bridge with no address", func() []row { r := good(); return append(r[:iAddr4], r[iAddr6+1:]...) }(), "E-CT-43"},
		{"vlan with no filtering", with(iNet, m{"vlan": 20}), "E-CT-44"},
		{"two networks on a bridge", plus(good(), row{path: "/container/network", f: m{"name": "apps2", "interface": "ctnet-apps"}}), "E-CT-45"},
		{"not isolated", with(iNet, m{"isolate": false}), "W-CT-40"},
		{"accepts into management", plus(with(iPolicy, m{"to": "01J0000000000000000000MGMT", "default-action": "accept"}),
			row{path: "/firewall/zone", id: "01J0000000000000000000MGMT", f: m{"name": "MGMT", "interfaces": []string{"mgmt0"}, "management": []string{"ssh"}}}), "W-CT-42"},
		{"private subnet out with no NAT", plus(func() []row {
			// RFC 1918 is what W-CT-43 is about, so this can't be a documentation range, which counts as public.
			r := good()
			r[iAddr4].f = m{"address": "10.20.0.1/24", "interface": "ctnet-apps"}
			r[iCT].f["address"] = "10.20.0.10"
			return r
		}(), row{path: "/firewall/policy", f: m{"from": zoneID, "to": "01J0000000000000000000WANZ"}},
			row{path: "/firewall/zone", id: "01J0000000000000000000WANZ", f: m{"name": "WAN", "interfaces": []string{"wan0"}}}), "W-CT-43"},
		{"no DNS access", without(iDNS), "W-CT-44"},
		{"mount over /proc", with(iMount, m{"destination": "/proc"}), "E-CT-50"},
		{"mount over a parent of /etc/hosts", with(iMount, m{"destination": "/etc"}), "E-CT-50"},
		{"mount on /tmp with tmpfs-tmp", with(iMount, m{"destination": "/tmp"}), "E-CT-50"},
		{"duplicate destination", plus(good(), row{path: "/container/mount", f: m{"container": ctID, "name": "other", "destination": "/data"}}), "E-CT-51"},
		{"quota below reservation", with(iMount, m{"quota": "1G", "reservation": "2G"}), "E-CT-52"},
		{"quotas above the total", plus(good(), row{path: "/container/settings", f: m{"total-quota": "512M"}}), "W-CT-50"},
		{"exec mount", with(iMount, m{"noexec": false}), "W-CT-51"},
		{"value and secret", with(iEnv, m{"secret": "secret:01J00000000000000000000001"}), "E-CT-60"},
		{"neither", with(iEnv, m{"value": nil}), "E-CT-60"},
		{"secret-sounding name", with(iEnv, m{"name": "DB_PASSWORD", "value": "hunter2"}), "E-CT-61"},
		{"credential-shaped value", with(iEnv, m{"name": "GREETING", "value": "ghp_0123456789abcdef"}), "E-CT-62"},
		{"duplicate name", plus(good(), row{path: "/container/env", f: m{"container": ctID, "name": "MODE", "value": "dev"}}), "E-CT-63"},
		{"delivery on a value", with(iEnv, m{"delivery": "env"}), "E-CT-64"},
		{"secret in the environment", with(iEnv, m{"value": nil, "secret": "secret:01J00000000000000000000001", "delivery": "env"}), "W-CT-60"},
		{"require with no key", with(iReg, m{"trusted-key": nil}), "E-CT-70"},
		{"none without force", with(iReg, m{"signature-policy": "none"}), "E-CT-71"},
		{"warn", with(iReg, m{"signature-policy": "warn"}), "W-CT-70"},
		{"duplicate host", plus(good(), row{path: "/container/registry", f: m{"name": "r2", "host": "registry.example.org", "trusted-key": []string{container.PublicKey.Example().Str()}}}), "E-CT-73"},
		{"password with no username", with(iReg, m{"password": "secret:01J00000000000000000000001"}), "E-CT-74"},
		{"a CA by both ways", with(iReg, m{"ca-pem": testCAPEM(t), "ca-certificate": "01J0000000000000000000CERT"}), "E-CT-98"},
		{"a CA that is no certificate", with(iReg, m{"ca-pem": "not a certificate"}), "E-CT-99"},
	}
	for _, c := range cases {
		ps := problems(t, c.rows)
		if !has(ps, c.code) {
			t.Errorf("%s: no %s in %v", c.name, c.code, ctCodes(ps))
		}
	}
}

func TestNearMissesDontFire(t *testing.T) {
	cases := []struct {
		name string
		rows []row
		code string
	}{
		{"root with its own ids", with(iCT, m{"user": "0"}), "E-CT-13"},
		{"root allowed", with(iCT, m{"user": "0", "userns": "none", "allow-root": true}), "E-CT-13"},
		{"own ids and group", with(iCT, m{"user": "1000:1000", "userns": "none"}), "E-CT-13"},
		{"group 0 in its own ids", with(iCT, m{"user": "1000:0"}), "E-CT-13"},
		{"system uid in its own ids", with(iCT, m{"user": "999:999"}), "E-CT-13"},
		{"addon range in its own ids", with(iCT, m{"user": "2000:2000"}), "E-CT-13"},
		{"addon range allowed", with(iCT, m{"user": "2000:2000", "userns": "none", "allow-root": true}), "E-CT-13"},
		{"1000 and 1999 shared", with(iCT, m{"user": "1999:1000", "userns": "none"}), "E-CT-13"},
		{"60000 shared", with(iCT, m{"user": "60000:60000", "userns": "none"}), "E-CT-13"},
		{"boundary 59999 plus one", with(iCT, m{"user": "60000:1000", "userns": "none"}), "E-CT-13"},
		{"IPv6 only", with(iCT, m{"address": nil}), "E-CT-16"},
		{"IPv4 only", with(iCT, m{"address6": nil}), "E-CT-16"},
		{"host part follows the prefix", with(iCT, m{"address6": "::10"}), "E-CT-17"},
		{"memory-high below max", with(iCT, m{"memory-high": "200M"}), "E-CT-21"},
		{"allowed sysctl", with(iCT, m{"sysctl": []string{"net.core.somaxconn=1024"}}), "E-CT-22"},
		{"tcp probe with a port", with(iCT, m{"health-probe": "tcp", "health-port": 80}), "E-CT-23"},
		{"auto with a tcp check", with(iCT, m{"update-policy": "auto", "health-probe": "tcp", "health-port": 80}), "E-CT-20"},
		{"under the prefix", with(iReg, m{"repository-prefix": "apps/"}), "E-CT-30"},
		{"under the prefix, written with no slash", with(iReg, m{"repository-prefix": "apps"}), "E-CT-30"},
		{"a CA by content", with(iReg, m{"ca-pem": testCAPEM(t)}), "E-CT-99"},
		{"a CA by content alone", with(iReg, m{"ca-pem": testCAPEM(t)}), "E-CT-98"},
		{"vlan with filtering", plus(with(iNet, m{"vlan": 20}), func() row { r := good()[iBridge]; r.f = m{"name": "ctnet-apps", "vlan-filtering": true}; return r }())[1:], "E-CT-44"},
		{"mount under /etc elsewhere", with(iMount, m{"destination": "/etc/app"}), "E-CT-50"},
		{"a not-secret name", with(iEnv, m{"name": "KEY_LENGTH", "value": "2048", "not-secret": true}), "E-CT-61"},
		{"public registry DNS by prefix", plus(without(iDNS), row{path: "/ip/dns/access", f: m{"src-type": "prefix", "prefix": "192.0.2.0/24", "action": "allow"}}), "W-CT-44"},
		{"NAT covers it", plus(func() []row {
			// RFC 1918, as in W-CT-43's firing case above.
			r := good()
			r[iAddr4].f = m{"address": "10.20.0.1/24", "interface": "ctnet-apps"}
			r[iCT].f["address"] = "10.20.0.10"
			return r
		}(), row{path: "/firewall/policy", f: m{"from": zoneID, "to": "01J0000000000000000000WANZ"}},
			row{path: "/firewall/zone", id: "01J0000000000000000000WANZ", f: m{"name": "WAN", "interfaces": []string{"wan0"}}},
			row{path: "/firewall/nat", f: m{"action": "masquerade", "src-address": []string{"10.20.0.0/16"}, "out-interface": "wan0"}}), "W-CT-43"},
	}
	for _, c := range cases {
		if ps := problems(t, c.rows); has(ps, c.code) {
			t.Errorf("%s: %s fired: %v", c.name, c.code, ctCodes(ps))
		}
	}
}

func TestReferences(t *testing.T) {
	good := []string{
		"registry.example.org/apps/tool:1.0",
		"registry.example.org:5000/apps/tool",
		"localhost/tool@" + container.SampleDigest,
		"registry.example.org/a/b/c:v1.2.3-rc1@" + container.SampleDigest,
	}
	for _, s := range good {
		if _, ok := container.ParseRef(s); !ok {
			t.Errorf("%s refused", s)
		}
	}
	r, _ := container.ParseRef("registry.example.org:5000/apps/tool:2@" + container.SampleDigest)
	if r.Host != "registry.example.org:5000" || r.Repository != "apps/tool" || r.Tag != "2" || r.Digest != container.SampleDigest {
		t.Errorf("split as %+v", r)
	}
	for _, s := range []string{
		"apps/tool:1.0",                         // a short name: no registry
		"tool",                                  // the same
		"registry.example.org/Apps/tool",        // upper case repository
		"registry.example.org/apps/tool@sha256", // a digest with no hex
		"registry.example.org:99999/apps/tool",  // port out of range
		"registry.example.org/apps/tool:1.0@sha512:" + strings.Repeat("0", 128),
	} {
		if _, ok := container.ParseRef(s); ok {
			t.Errorf("%s taken", s)
		}
	}
	if _, err := container.ImageWithDigest.Normalize("registry.example.org/apps/tool:1.0"); err == nil {
		t.Error("an image with no digest was taken")
	}
}

func TestAddress6HostParts(t *testing.T) {
	for in, want := range map[string]bool{"::10": true, "::1:2:3:4": true, "2001:db8:1::10": false} {
		a := netip.MustParseAddr(in)
		if container.HostPart(a) != want {
			t.Errorf("%s host part: %v", in, !want)
		}
	}
	got := container.WithPrefix(netip.MustParseAddr("::10"), netip.MustParsePrefix("2001:db8:7::/64"))
	if got.String() != "2001:db8:7::10" {
		t.Errorf("got %s", got)
	}
	for _, bad := range []string{"fe80::1", "ff02::1", "::", "::ffff:192.0.2.1", "192.0.2.1"} {
		if _, err := container.Address6.Normalize(bad); err == nil {
			t.Errorf("%s taken", bad)
		}
	}
	// A host part resolves against the bridge's prefix, and follows it.
	cfg := build(t, with(iCT, m{"address6": "::10"}))
	ct, _ := cfg.Row("/container", ctID)
	_, v6 := container.Addresses(cfg, ct)
	if len(v6) != 1 || v6[0].String() != "2001:db8:1::10" {
		t.Errorf("resolved to %v", v6)
	}
}

func TestPublicKeys(t *testing.T) {
	if _, err := container.PublicKey.Normalize(container.PublicKey.Example().Str()); err != nil {
		t.Fatal(err)
	}
	pemKey := "-----BEGIN PUBLIC KEY-----\n" + container.PublicKey.Example().Str() + "\n-----END PUBLIC KEY-----\n"
	v, err := container.PublicKey.Normalize(pemKey)
	if err != nil || v.Str() != container.PublicKey.Example().Str() {
		t.Fatalf("PEM: %v %q", err, v.Str())
	}
	// An RSA key is refused (A-405): this is a 512-bit one's SubjectPublicKeyInfo.
	rsa := "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMLqo0hKrRGRCxGHCkjOkAzbRxnOGtJ5jaXcOTMMB0WS2fMPSjYXSc3W0cCWS1QDtw9h4SuYm4bkymBBN6P3WLsCAwEAAQ=="
	if _, err := container.PublicKey.Normalize(rsa); err == nil || !strings.Contains(err.Error(), "E-CT-72") {
		t.Errorf("RSA: %v", err)
	}
	if _, err := container.PublicKey.Normalize("not a key"); err == nil {
		t.Error("garbage taken")
	}
	if fp := container.KeyFingerprint(container.PublicKey.Example().Str()); !strings.HasPrefix(fp, "sha256:") || len(fp) != 71 {
		t.Errorf("fingerprint %q", fp)
	}
}

func TestCPUs(t *testing.T) {
	for in, want := range map[string]string{"1": "1", "1.50": "1.5", "0.25": "0.25"} {
		v, err := container.CPUs.Normalize(in)
		if err != nil || v.Str() != want {
			t.Errorf("%s: %v %q", in, err, v.Str())
		}
	}
	for _, bad := range []string{"0", "0.001", "-1", "2000", "1e3"} {
		if _, err := container.CPUs.Normalize(bad); err == nil {
			t.Errorf("%s taken", bad)
		}
	}
	if container.ParseCPUs("1.5") != 1500000 {
		t.Error("1.5 CPUs")
	}
}

// Every container gets a host-end number and an id range, kept for its life (A-401).
func TestContainersAllocateTheirNumbers(t *testing.T) {
	reg, _ := all.Registry()
	o := reg.Object("/container")
	if !slices.Contains(o.Allocate, schema.PoolCTVeth) || !slices.Contains(o.Allocate, schema.PoolCTUserns) {
		t.Fatalf("allocates %v", o.Allocate)
	}
	p := schema.Pools[schema.PoolCTUserns]
	last := uint64(schema.CTUsernsBase) + uint64(p.Max)*schema.CTUsernsSize + schema.CTUsernsSize - 1
	if last >= 1<<32-1 {
		t.Errorf("the last range ends at %d, past uid_t", last)
	}
	if first := schema.CTUsernsBase + uint64(p.Min)*schema.CTUsernsSize; first <= 65535 {
		t.Errorf("the first range starts at %d, inside host ids", first)
	}
	if v := schema.Pools[schema.PoolCTVeth]; len(fmt.Sprintf("ct%d", v.Max)) > 15 {
		t.Error("ct<n> can outgrow an interface name")
	}
}

// testCAPEM is a self-signed CA certificate, made here so no real one is in the repo.
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "registry test CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A repository is under a prefix by path segment: acme matches acme and acme/x, not
// acme-x/y. Controls: the matching ones.
func TestUnderPrefix(t *testing.T) {
	for _, tc := range []struct {
		repo, prefix string
		want         bool
	}{
		{"acme/x", "acme", true}, {"acme/x", "acme/", true}, {"acme", "acme", true}, {"acme/a/b", "acme/a", true},
		{"acme-x/y", "acme", false}, {"acme-x/y", "acme/", false}, {"acmex", "acme", false}, {"other/acme/x", "acme", false},
		{"anything/x", "", true},
	} {
		if got := container.UnderPrefix(tc.repo, tc.prefix); got != tc.want {
			t.Errorf("UnderPrefix(%q, %q) = %v, want %v", tc.repo, tc.prefix, got, tc.want)
		}
	}
}

// E-CT-32 is the key's own rule: two image rows with one digest are refused as E-UNIQUE, which the
// image object has no code of its own beside. The row with another digest is the control.
func TestTwoImageRowsWithOneDigestAreRefused(t *testing.T) {
	unique := func(rows []row) int {
		n := 0
		reg, _ := all.Registry()
		cfg := build(t, rows)
		for _, p := range schema.ValidateConfig(reg, cfg, cfg, "") {
			if p.Code == "E-UNIQUE" && p.Path == "/container/image" {
				n++
			}
		}
		return n
	}
	other := "sha256:" + strings.Repeat("cd", 32)
	same := plus(good(), row{path: "/container/image", id: "01J00000000000000000000IM2", f: m{"digest": dig, "reference": "registry.example.org/apps/other:1.0"}})
	diff := plus(good(), row{path: "/container/image", id: "01J00000000000000000000IM2", f: m{"digest": other, "reference": "registry.example.org/apps/other:1.0"}})
	if unique(same) != 1 || unique(diff) != 0 {
		t.Errorf("one digest twice: %d refusals, another digest: %d", unique(same), unique(diff))
	}
}
