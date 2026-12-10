package kea

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// find collects every object in a decoded config whose name is name.
func find(v any, name string, out *[]map[string]any) {
	switch x := v.(type) {
	case map[string]any:
		if x["name"] == name {
			*out = append(*out, x)
		}
		for _, c := range x {
			find(c, name, out)
		}
	case []any:
		for _, c := range x {
			find(c, name, out)
		}
	}
}

// A string option goes to Kea whole, comma and all, and is not cut at the comma.
func TestStringOptionsKeepAComma(t *testing.T) {
	const url = "https://portal.example/login?a=1,2"
	const boot = "boot,v2.efi"
	const tftp = "tftp,1.example"
	check := func(t *testing.T, doc any, name, want string) {
		t.Helper()
		var got []map[string]any
		find(doc, name, &got)
		if len(got) == 0 {
			t.Fatalf("no option %s", name)
		}
		for _, o := range got {
			if o["csv-format"] != false {
				t.Errorf("%s is written as comma-separated data: %v", name, o)
			}
			b, err := hex.DecodeString(o["data"].(string))
			if err != nil || string(b) != want {
				t.Errorf("%s data %v decodes to %q, want %q", name, o["data"], b, want)
			}
		}
	}
	e := build(t,
		rowSpec{dhcpsrv.PoolPath, map[string]any{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.199"}}},
		rowSpec{dhcpsrv.NetworkPath, map[string]any{"address": "192.0.2.0/24", "captive-portal-url": url,
			"tftp-server-name": tftp, "boot-file-name": boot, "boot-file-option": true}},
		rowSpec{dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "lan0", "address-pool": "lanpool"}},
		rowSpec{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan0"}})
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("192.0.2.1/24")}}}})
	if err != nil {
		t.Fatal(err)
	}
	var doc any = decode(t, out.Config4, "Dhcp4")
	check(t, doc, "v4-captive-portal", url)
	check(t, doc, "tftp-server-name", tftp)
	check(t, doc, "boot-file-name", boot)
	e6 := build(t, rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "2001:db8:0:100::/56", "captive-portal-url": url}})
	out6, err := Compile(Input{Eff: e6, Paths: paths(), Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	doc = decode(t, out6.Config6, "Dhcp6")
	check(t, doc, "v6-captive-portal", url)
	if strings.Contains(string(out6.Config6), "login?a=1,2") {
		t.Error("the URL is written as text")
	}
}

// A custom option of type auto that is a standard one-string option keeps its comma (the
// bytes are written, csv-format off); a standard list option (code 6) stays a list of two.
func TestAutoStringOptionKeepsAComma(t *testing.T) {
	e := build(t,
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "rootp", "code": 17, "type": "auto", "value": "iscsi:192.0.2.9::::iqn.2026-11.net.example:a,b"}},
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "dnsl", "code": 6, "type": "auto", "value": "192.0.2.1, 192.0.2.2"}},
		rowSpec{dhcpsrv.PoolPath, map[string]any{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.199"}}},
		rowSpec{dhcpsrv.NetworkPath, map[string]any{"address": "192.0.2.0/24", "dhcp-options": []any{"rootp", "dnsl"}}},
		rowSpec{dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "lan0", "address-pool": "lanpool"}},
		rowSpec{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan0"}})
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("192.0.2.1/24")}}}})
	if err != nil {
		t.Fatal(err)
	}
	doc := decode(t, out.Config4, "Dhcp4")
	var root, dns []map[string]any
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			switch x["code"] {
			case float64(17):
				root = append(root, x)
			case float64(6):
				dns = append(dns, x)
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(doc)
	if len(root) == 0 || len(dns) == 0 {
		t.Fatalf("options missing: %d %d", len(root), len(dns))
	}
	if root[0]["csv-format"] != false {
		t.Errorf("code 17 is written as comma-separated data: %v", root[0])
	}
	if b, err := hex.DecodeString(root[0]["data"].(string)); err != nil || !strings.HasSuffix(string(b), ":a,b") {
		t.Errorf("code 17 data %v", root[0]["data"])
	}
	if dns[0]["csv-format"] == false || dns[0]["data"] != "192.0.2.1, 192.0.2.2" {
		t.Errorf("control, code 6: %v", dns[0])
	}
}
