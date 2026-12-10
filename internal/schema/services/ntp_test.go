package services_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/services"
)

// The time options' codes, each with its near miss.
func TestNTPOptionCodes(t *testing.T) {
	cl := func(f m) cfgRow { return cfgRow{path: "/system/ntp/client", fields: f} }
	src := func(f m) cfgRow {
		r := m{"address": "time.example.net"}
		for k, v := range f {
			r[k] = v
		}
		return cfgRow{path: "/system/ntp/client/server", fields: r}
	}
	sv := func(f m) cfgRow {
		r := m{"disabled": false}
		for k, v := range f {
			r[k] = v
		}
		return cfgRow{path: "/system/ntp/server", fields: r}
	}
	want(t, "two IPv4 source addresses", problems(t, cl(m{"source-address": []string{"192.0.2.1", "192.0.2.2"}}), src(nil)), "E-NTP-6", true)
	want(t, "one of each family", problems(t, cl(m{"source-address": []string{"192.0.2.1", "2001:db8::2"}}), src(nil)), "E-NTP-6", false)
	want(t, "two IPv6 source addresses", problems(t, cl(m{"source-address": []string{"2001:db8::1", "2001:db8::2"}}), src(nil)), "E-NTP-6", true)
	want(t, "an IPv6 literal with family ipv4", problems(t, src(m{"address": "2001:db8::7", "family": "ipv4"})), "E-NTP-7", true)
	want(t, "an IPv4 literal with family ipv6", problems(t, src(m{"address": "192.0.2.7", "family": "ipv6"})), "E-NTP-7", true)
	want(t, "an IPv6 literal with family ipv6", problems(t, src(m{"address": "2001:db8::7", "family": "ipv6"})), "E-NTP-7", false)
	want(t, "a name with a family", problems(t, src(m{"family": "ipv4"})), "E-NTP-7", false)
	want(t, "nts with a family", problems(t, src(m{"nts": true, "family": "ipv6"})), "E-NTP-8", true)
	want(t, "nts with no family", problems(t, src(m{"nts": true})), "E-NTP-8", false)
	want(t, "maxchange", problems(t, cl(m{"maxchange-offset": "1000s"}), src(nil)), "W-NTP-11", true)
	want(t, "no maxchange", problems(t, cl(nil), src(nil)), "W-NTP-11", false)
	want(t, "local-orphan without local-clock", problems(t, sv(m{"local-orphan": true})), "W-NTP-12", true)
	want(t, "local-distance without local-clock", problems(t, sv(m{"local-distance": "3"})), "W-NTP-12", true)
	want(t, "local-orphan with local-clock", problems(t, sv(m{"local-orphan": true, "local-clock": true, "local-stratum": 8})), "W-NTP-12", false)
}

// A source's symmetric key: its three settings go together, exclude nts, and a number is one key.
func TestNTPSourceKey(t *testing.T) {
	const ref1, ref2 = "secret:01J0000000000000000000KEY1", "secret:01J0000000000000000000KEY2"
	src := func(addr string, f m) cfgRow {
		r := m{"address": addr}
		for k, v := range f {
			r[k] = v
		}
		return cfgRow{path: "/system/ntp/client/server", fields: r}
	}
	keyed := m{"key-id": 5, "key-type": "SHA256", "key": ref1}
	want(t, "a key with its number and secret", problems(t, src("192.0.2.9", keyed)), "E-NTP-11", false)
	want(t, "a key with its number and secret, nts off", problems(t, src("192.0.2.9", keyed)), "E-NTP-10", false)
	want(t, "a number and no secret", problems(t, src("192.0.2.9", m{"key-id": 5})), "E-NTP-11", true)
	want(t, "a secret and no number", problems(t, src("192.0.2.9", m{"key": ref1})), "E-NTP-11", true)
	want(t, "no key at all", problems(t, src("192.0.2.9", nil)), "E-NTP-11", false)
	want(t, "a key with nts", problems(t, src("nts.example.net", m{"key-id": 5, "key": ref1, "nts": true})), "E-NTP-10", true)
	want(t, "nts alone", problems(t, src("nts.example.net", m{"nts": true})), "E-NTP-10", false)
	want(t, "an IPv6 source with a key", problems(t, src("2001:db8::9", keyed)), "E-NTP-11", false)
	want(t, "one number, two secrets", problems(t, src("192.0.2.9", keyed), src("198.51.100.9", m{"key-id": 5, "key-type": "SHA256", "key": ref2})), "E-NTP-12", true)
	want(t, "one number, two types", problems(t, src("192.0.2.9", keyed), src("198.51.100.9", m{"key-id": 5, "key-type": "SHA512", "key": ref1})), "E-NTP-12", true)
	want(t, "one number, one key, as the default type", problems(t, src("192.0.2.9", keyed), src("198.51.100.9", m{"key-id": 5, "key": ref1})), "E-NTP-12", false)
	want(t, "two numbers", problems(t, src("192.0.2.9", keyed), src("198.51.100.9", m{"key-id": 6, "key": ref2})), "E-NTP-12", false)
	want(t, "MD5", problems(t, src("192.0.2.9", m{"key-id": 5, "key-type": "MD5", "key": ref1})), "W-NTP-13", true)
	want(t, "SHA256 is not MD5", problems(t, src("192.0.2.9", keyed)), "W-NTP-13", false)
	// An authenticated source with authselectmode mix warns, a plain one does not.
	cl := cfgRow{path: "/system/ntp/client", fields: m{}}
	want(t, "keyed with mix", problems(t, cl, src("192.0.2.9", keyed)), "W-NTP-4", true)
	want(t, "plain with mix", problems(t, cl, src("192.0.2.9", nil)), "W-NTP-4", false)
}

// The secret is a reference in the config, so a plain value can't be stored, and its rule keeps a line
// of the key file from being changed through it.
func TestNTPKeyIsASecret(t *testing.T) {
	f := services.NTPSource.Field("key")
	if f == nil {
		t.Fatal("no key field")
	}
	if _, ok := f.Type.(schema.SecretType); !ok {
		t.Fatalf("key is %T, not a secret", f.Type)
	}
	if _, err := f.Type.Normalize("correct-horse-battery-staple"); err == nil {
		t.Error("a plain value was taken as the config's value")
	}
	for in, ok := range map[string]bool{"abcdef": true, "HEX:00ff": true, "HEX:0f1": false, "HEX:zz": false, "a b": false, "a\nb": false, "a\tb": false, "": false} {
		if err := services.CheckNTPKey([]byte(in)); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// W-NTP-8: a server with nobody allowed warns, and a DHCP network counts as somebody (the near miss).
func TestNTPAllowedNetworksCountAsAllowed(t *testing.T) {
	net := cfgRow{path: "/ip/dhcp-server/network", fields: m{"address": "192.0.2.0/24"}}
	sv := func(f m) cfgRow { return cfgRow{path: "/system/ntp/server", fields: f} }
	want(t, "nobody", problems(t, net, sv(m{"disabled": false})), "W-NTP-8", true)
	want(t, "a network", problems(t, cfgRow{path: "/ip/dhcp-server/network", id: "01J00000000000000000000N01", fields: m{"address": "192.0.2.0/24"}}, sv(m{"disabled": false, "allowed-networks": []string{"01J00000000000000000000N01"}})), "W-NTP-8", false)
	want(t, "a prefix", problems(t, net, sv(m{"disabled": false, "allowed-prefixes": []string{"2001:db8::/32"}})), "W-NTP-8", false)
}

// E-NTP-13's rule: chronyd refuses an AES key that is not 16 bytes (AES128) or 32 (AES256), as
// characters or as HEX: and twice as many digits (read from chronyd 4.8's log in the lab), and the
// hashes take any length. The message never quotes the key.
func TestNTPKeyLengthByType(t *testing.T) {
	k16, k32 := "0123456789abcdef", "0123456789abcdef0123456789abcdef"
	h16, h32 := "HEX:"+strings.Repeat("0a", 16), "HEX:"+strings.Repeat("0a", 32)
	cases := []struct {
		typ, key string
		ok       bool
	}{
		{"AES128", k16, true}, {"AES128", h16, true}, {"AES128", k32, false}, {"AES128", h32, false}, {"AES128", "short", false}, {"AES128", "HEX:0011", false},
		{"AES256", k32, true}, {"AES256", h32, true}, {"AES256", k16, false}, {"AES256", h16, false},
		{"SHA256", "short", true}, {"SHA256", k32, true}, {"MD5", "x", true}, {"SHA3-512", k16, true},
	}
	for _, c := range cases {
		err := services.NTPKeyLength(c.typ, []byte(c.key))
		if (err == nil) != c.ok {
			t.Errorf("%s with %d bytes: %v", c.typ, len(c.key), err)
		}
		if err != nil && strings.Contains(err.Error(), c.key) {
			t.Errorf("the message quotes the key: %v", err)
		}
	}
}

// chronyd 4.8 (read in the lab, 2026-11-28) matches the key file's prefixes in capitals only: HEX:zz is not
// decoded and is refused here, ASCII: is a prefix whose text alone is counted, and hex: or Ascii: are plain
// text, which is what the rule then counts. The near misses are the same keys written right.
func TestNTPKeyPrefixesAreChronyds(t *testing.T) {
	for _, k := range []string{"HEX:zz", "HEX:abc", "HEX:", "ASCII:x y"} {
		if err := services.CheckNTPKey([]byte(k)); err == nil {
			t.Errorf("%q passes the key rule", k)
		}
	}
	for _, k := range []string{"HEX:0a0b", "HEX:0A0B", "ASCII:secret", "plainword", "hex:zz", "Ascii:x"} {
		if err := services.CheckNTPKey([]byte(k)); err != nil {
			t.Errorf("%q: %v", k, err)
		}
	}
	k16 := "0123456789abcdef"
	cases := []struct {
		typ, key string
		ok       bool
	}{
		{"AES128", "ASCII:" + k16, true}, {"AES128", "ASCII:" + k16 + "x", false}, {"AES128", "ASCII:short", false},
		{"AES256", "ASCII:" + k16 + k16, true}, {"AES256", "ASCII:" + k16, false},
		{"AES128", "HEX:" + strings.Repeat("0a", 16), true},
		// hex: and ascii: are plain text to chronyd, so the 36 and 22 characters are the length.
		{"AES128", "hex:" + strings.Repeat("0a", 16), false}, {"AES128", "ascii:" + k16, false},
	}
	for _, c := range cases {
		if err := services.NTPKeyLength(c.typ, []byte(c.key)); (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.typ, c.key, err)
		}
	}
}
