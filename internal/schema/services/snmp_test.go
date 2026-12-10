package services_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

const sref1, sref2 = "secret:01J00000000000000000000001", "secret:01J00000000000000000000002"

func snmpOK() []cfgRow {
	return []cfgRow{
		{path: "/firewall/zone", id: lanID, fields: m{"name": "MGMT", "interfaces": []string{"lan"}, "management": []string{"snmp"}}},
		{path: "/ip/address", fields: m{"address": "192.0.2.1/24", "interface": "lan"}},
		{path: "/ipv6/address", fields: m{"address": "2001:db8::1/64", "interface": "lan"}},
		{path: "/system/snmp", fields: m{"disabled": false, "listen-address": []string{"192.0.2.1", "[2001:db8::1]:1161", "lan"}}},
		snmpUser(nil),
	}
}

func snmpUser(f m) cfgRow {
	u := m{"name": "alice", "authentication-password": sref1, "encryption-password": sref2, "allowed-from": []string{"192.0.2.0/24"}}
	for k, v := range f {
		if v == nil {
			delete(u, k)
			continue
		}
		u[k] = v
	}
	return cfgRow{path: "/system/snmp/user", fields: u}
}

func with(base []cfgRow, i int, row cfgRow) []cfgRow {
	out := append([]cfgRow{}, base...)
	if i < 0 {
		return append(out, row)
	}
	out[i] = row
	return out
}

// E-SNMP-5: a password or community is checked as it's written, as only its reference is stored.
func TestSNMPSecretsAreChecked(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"authentication-password", "encryption-password", "community"} {
		st, ok := reg.Object("/system/snmp/user").Field(f).Type.(schema.SecretType)
		if !ok || st.Check == nil {
			t.Fatalf("%s isn't a checked secret", f)
		}
		for _, bad := range []string{"short", "seven77", `has"quote`, "has\nline"} {
			if st.Check([]byte(bad)) == nil {
				t.Errorf("%s took %q", f, bad)
			}
		}
		if err := st.Check([]byte("eight888")); err != nil {
			t.Errorf("%s refused 8 characters: %v", f, err)
		}
	}
}

func TestSNMPValidation(t *testing.T) {
	// The addresses' interface isn't defined, which /ip/address notes. Only SNMP's own codes count.
	for _, p := range problems(t, snmpOK()...) {
		if len(p.Code) > 6 && p.Code[2:6] == "SNMP" {
			t.Fatalf("the near miss has %v", p)
		}
	}
	agent := func(f m) cfgRow { return cfgRow{path: "/system/snmp", fields: f} }
	want(t, "no listen-address", problems(t, with(snmpOK(), 3, agent(m{"disabled": false}))...), "E-SNMP-1", true)
	want(t, "no user", problems(t, snmpOK()[:4]...), "E-SNMP-2", true)
	want(t, "only a disabled user", problems(t, with(snmpOK(), 4, snmpUser(m{"disabled": true}))...), "E-SNMP-2", true)
	noZone := with(snmpOK(), 0, cfgRow{path: "/firewall/zone", id: lanID, fields: m{"name": "MGMT", "interfaces": []string{"lan"}, "management": []string{"ssh"}}})
	want(t, "no zone names snmp", problems(t, noZone...), "E-SNMP-3", true)
	want(t, "disabled, with no zone", problems(t, with(noZone, 3, agent(m{"disabled": true}))...), "E-SNMP-3", false)
	want(t, "v2c with no community", problems(t, with(snmpOK(), 4, snmpUser(m{"version": "v2c", "authentication-password": nil, "encryption-password": nil}))...), "E-SNMP-4", true)
	want(t, "priv with no encryption password", problems(t, with(snmpOK(), 4, snmpUser(m{"encryption-password": nil}))...), "E-SNMP-6", true)
	want(t, "auth needs no encryption password", problems(t, with(snmpOK(), 4, snmpUser(m{"security": "auth", "encryption-password": nil}))...), "E-SNMP-6", false)
	want(t, "an empty allowed-from", problems(t, with(snmpOK(), 4, snmpUser(m{"allowed-from": []string{}}))...), "E-SNMP-7", true)
	target := func(f m) cfgRow {
		r := m{"address": "2001:db8:9::9", "user": "alice"}
		for k, v := range f {
			r[k] = v
		}
		return cfgRow{path: "/system/snmp/trap-target", fields: r}
	}
	want(t, "a target's user unknown", problems(t, with(snmpOK(), -1, target(m{"user": "bob"}))...), "E-SNMP-8", true)
	want(t, "a target's user known", problems(t, with(snmpOK(), -1, target(nil))...), "E-SNMP-8", false)
	want(t, "an interface with no address", problems(t, with(snmpOK(), 3, agent(m{"disabled": false, "listen-address": []string{"wan"}}))...), "E-SNMP-9", true)
	// A leased address (A-3607): an interface with an enabled DHCP client is accepted without a static address,
	// as with sshd's and the web listener's; the same interface with no client, or a disabled one, is still refused.
	wanAgent := agent(m{"disabled": false, "listen-address": []string{"wan"}})
	for _, tc := range []struct {
		name string
		path string
		f    m
		bad  bool
	}{
		{"a DHCPv4 client on it", "/ip/dhcp-client", m{"interface": "wan"}, false},
		{"a DHCPv6 client on it", "/ipv6/dhcp-client", m{"interface": "wan"}, false},
		{"a disabled client on it", "/ip/dhcp-client", m{"interface": "wan", "disabled": true}, true},
		{"a client on another interface", "/ip/dhcp-client", m{"interface": "lan"}, true},
	} {
		want(t, "listen-address wan with "+tc.name, problems(t, append(with(snmpOK(), 3, wanAgent), cfgRow{path: tc.path, fields: tc.f})...), "E-SNMP-9", tc.bad)
	}
	want(t, "src-address of the other family", problems(t, with(snmpOK(), -1, target(m{"src-address": "192.0.2.1"}))...), "E-SNMP-11", true)
	want(t, "src-address not the box's", problems(t, with(snmpOK(), -1, target(m{"src-address": "2001:db8::77"}))...), "E-SNMP-11", true)
	want(t, "src-address the box's", problems(t, with(snmpOK(), -1, target(m{"src-address": "2001:db8::1"}))...), "E-SNMP-11", false)

	two := with(snmpOK(), -1, snmpUser(m{"name": "bob", "allowed-from": []string{"198.51.100.0/24"}}))
	want(t, "two users, two sources", problems(t, two...), "W-SNMP-1", true)
	want(t, "two users, one source", problems(t, with(snmpOK(), -1, snmpUser(m{"name": "bob"}))...), "W-SNMP-1", false)
	want(t, "v2c", problems(t, with(snmpOK(), 4, snmpUser(m{"version": "v2c", "community": sref1, "authentication-password": nil, "encryption-password": nil}))...), "W-SNMP-2", true)
	want(t, "MD5", problems(t, with(snmpOK(), 4, snmpUser(m{"authentication-protocol": "MD5"}))...), "W-SNMP-3", true)
	want(t, "DES", problems(t, with(snmpOK(), 4, snmpUser(m{"encryption-protocol": "DES"}))...), "W-SNMP-3", true)
	want(t, "any source", problems(t, with(snmpOK(), 4, snmpUser(m{"allowed-from": []string{"::/0"}}))...), "W-SNMP-4", true)
	want(t, "noauth", problems(t, with(snmpOK(), 4, snmpUser(m{"security": "noauth", "authentication-password": nil, "encryption-password": nil}))...), "W-SNMP-6", true)
	want(t, "a view of hrSWRun", problems(t, with(snmpOK(), 4, snmpUser(m{"view": []string{".1.3.6.1.2.1.25.4.2"}}))...), "W-SNMP-7", true)
	want(t, "a view of the system group", problems(t, with(snmpOK(), 4, snmpUser(m{"view": []string{".1.3.6.1.2.1.1", ".1"}}))...), "W-SNMP-7", false)
}

// A community or password that could change the meaning of its snmpd.conf line is refused.
func TestSNMPSecretsRefuseWhatSplitsALine(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"authentication-password", "encryption-password", "community"} {
		st := reg.Object("/system/snmp/user").Field(f).Type.(schema.SecretType)
		for _, bad := range []string{"x 0.0.0.0/0", "has\ttab1", "has#hash1", `back\slash`, "has'quote", "trail1234 ", "nul\x00byte1"} {
			if st.Check([]byte(bad)) == nil {
				t.Errorf("%s took %q", f, bad)
			}
		}
		// Positive control: ordinary values, and punctuation that is safe, still pass.
		for _, ok := range []string{"eight888", "Correct-Horse_Battery.9!", "a%b&c*d=e+f/g:h;i?j@k~l"} {
			if err := st.Check([]byte(ok)); err != nil {
				t.Errorf("%s refused %q: %v", f, ok, err)
			}
		}
	}
}

// Contact and location are written as the rest of the line, so a trailing backslash is refused.
func TestSNMPFreeTextRefusesALineContinuation(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"contact", "location"} {
		ty := reg.Object("/system/snmp").Field(f).Type
		if _, err := ty.Normalize(`rack 4 \`); err == nil {
			t.Errorf("%s took a trailing backslash", f)
		}
		for _, ok := range []string{"Rack 4, row B # 2", `A\B {{internal}} $HOME "x"`, ""} {
			if _, err := ty.Normalize(ok); err != nil {
				t.Errorf("%s refused %q: %v", f, ok, err)
			}
		}
	}
}

// E-SNMP-12: an engine id set beside a type to build one from.
func TestSNMPEngineIDTypeNeedsNoID(t *testing.T) {
	agent := func(f m) cfgRow {
		r := m{"disabled": false, "listen-address": []string{"192.0.2.1"}}
		for k, v := range f {
			r[k] = v
		}
		return cfgRow{path: "/system/snmp", fields: r}
	}
	want(t, "both", problems(t, with(snmpOK(), 3, agent(m{"engine-id-type": "mac", "engine-id": "80001f8805aabbccddeeff00112233"}))...), "E-SNMP-12", true)
	want(t, "the type alone", problems(t, with(snmpOK(), 3, agent(m{"engine-id-type": "mac"}))...), "E-SNMP-12", false)
	want(t, "the id alone", problems(t, with(snmpOK(), 3, agent(m{"engine-id": "80001f8805aabbccddeeff00112233"}))...), "E-SNMP-12", false)
	want(t, "an interface with no type", problems(t, with(snmpOK(), 3, agent(m{"engine-id-interface": "lan"}))...), "E-SNMP-13", true)
	want(t, "an interface with an id", problems(t, with(snmpOK(), 3, agent(m{"engine-id-interface": "lan", "engine-id": "80001f8805aabbccddeeff00112233"}))...), "E-SNMP-13", true)
	want(t, "an interface with a type", problems(t, with(snmpOK(), 3, agent(m{"engine-id-interface": "lan", "engine-id-type": "mac"}))...), "E-SNMP-13", false)
}
