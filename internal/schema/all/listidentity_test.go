package all

import (
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// identityFirst are the lists whose first column is neither the key nor the view's key, each with what names a row
// there. An event or a log row is told apart by when it happened, and a connection by its ends; the rest have no
// name, and a person says which row by its address or its first match.
var identityFirst = map[string]string{
	"/container/env": "name", "/container/mount": "name", "/firewall/alias-list/entry": "address", "/firewall/mangle": "name", "/firewall/nat": "name",
	"/firewall/policy": "from", "/firewall/port-map/entry": "external-port", "/interface/bridge/vlan": "vlan-ids", "/interface/wireguard/peer": "public-key",
	"/ip/dhcp-server/lease": "mac-address", "/ip/dns/view-server": "address", "/ipv6/dhcp-server/lease": "duid", "/queue/shaper": "interface",
	"/routing/bgp/ao-key": "key-id", "/routing/filter": "chain", "/routing/ospf/auth-key": "key-id", "/routing/ospf/interface": "interfaces",
	"/routing/rpki/roa": "prefix", "/system/logging/rule": "topics", "/system/snmp/trap-target": "address", "/system/trigger/action": "trigger",
	"/system/trigger/condition": "trigger", "/firewall/rule": "name",
	"/ip/address":                      "address",
	"/ip/neighbor":                     "address",
	"/ipv6/address":                    "address",
	"/ipv6/neighbor":                   "address",
	"/ip/dns/access":                   "src-type",
	"/ip/dns/static":                   "name",
	"/ipv6/nd/prefix":                  "prefix",
	"/ip/route":                        "dst-address",
	"/ipv6/route":                      "dst-address",
	"/routing/rule":                    "action",
	"/firewall/connection":             "status:protocol",
	"/firewall/connection-log":         "status:sequence",
	"/firewall/history":                "status:id",
	"/interface/l2tp-client/session":   "status:client",
	"/interface/pppoe-client/session":  "status:client",
	"/ip/dhcp-client/lease-history":    "status:interface",
	"/ip/dhcp-server/lease-history":    "status:address",
	"/ipv6/dhcp-client/prefix-history": "status:interface",
	"/ipv6/dhcp-server/lease-history":  "status:address",
	"/log":                             "status:time",
	"/routing/bfd/session":             "status:address",
	"/routing/bgp/session/history":     "status:peer",
	"/routing/ospf/neighbor":           "status:instance",
	"/system/addresses/stale-literals": "status:object",
	"/system/allocation":               "status:pool",
	"/system/certificate/challenge":    "status:certificate",
	"/system/health":                   "status:severity",
	"/system/health/history":           "status:time",
	"/system/lldp/neighbor":            "status:interface",
	"/system/update/history":           "status:id",
	"/system/user/session":             "status:id",
	"/ip/dns/dynamic-server":           "address",
	"/ip/dhcp-server/active":           "status:address",
	"/ipv6/dhcp-server/active":         "status:address",
}

// firstColumn is the first column a list shows until its user chooses: what the window works out (the key, then the
// first short field, or a view's first status field) unless the schema declares columns.
func firstColumn(o *schema.Object) string {
	if len(o.ListColumns) > 0 {
		return o.ListColumns[0]
	}
	if o.Key != "" {
		return o.Key
	}
	for _, f := range o.Fields {
		if f.Name == "disabled" || f.Advanced || f.Type.Kind() == "secret" || f.Type.Kind() == "list" {
			continue
		}
		return f.Name
	}
	if len(o.Status) > 0 {
		return "status:" + o.Status[0].Name
	}
	return ""
}

// The first column of every list names the row (A-4881): a key, the key of a view, or the first column its table
// lists with the reason it is what tells rows apart. A list that opened with rates and no name, 27 anonymous rows,
// was the fault this holds.
func TestEveryListLeadsWithWhatNamesTheRow(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	lists := 0
	for _, p := range reg.Paths() {
		o := reg.Object(p)
		if o.Kind == schema.Singleton {
			continue
		}
		lists++
		first := firstColumn(o)
		ok := first == o.Key || (o.ViewKey != "" && (first == o.ViewKey || first == "status:"+o.ViewKey)) || first == identityFirst[p]
		if !ok {
			bad = append(bad, p+": opens with "+first)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("lists whose first column is not what names a row:\n%s", strings.Join(bad, "\n"))
	}
	if lists < 100 {
		t.Errorf("only %d lists were looked at", lists)
	}
	// Every entry of the table is a list and still needed: one the key or the view's key now covers is taken out.
	for p, col := range identityFirst {
		o := reg.Object(p)
		switch {
		case o == nil:
			t.Errorf("%s is in identityFirst and is no object", p)
		case col == o.Key || col == o.ViewKey:
			t.Errorf("%s is in identityFirst and its own key names the row", p)
		case firstColumn(o) != col:
			t.Errorf("%s: identityFirst says %s and the list opens with %s", p, col, firstColumn(o))
		}
	}
}

// The control: the check finds the interface view as it was, with rates and nothing that names a row.
func TestTheListIdentityCheckCanFail(t *testing.T) {
	o := &schema.Object{Path: "/x", Kind: schema.Collection, View: true, ViewKey: "name",
		ListColumns: []string{"status:rx-rate", "status:tx-rate", "status:rate-history"}}
	first := firstColumn(o)
	if first == o.Key || first == "status:"+o.ViewKey || first == identityFirst["/x"] {
		t.Fatalf("a list opening with %s passes the check", first)
	}
	o.ListColumns = []string{"status:name", "status:rx-rate"}
	if first = firstColumn(o); first != "status:"+o.ViewKey {
		t.Fatalf("the positive control fails: %s", first)
	}
}
