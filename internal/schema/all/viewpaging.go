package all

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
)

// viewPaging is, for each view whose rows have a field that is one row's identity, that field (`ViewKey`)
// and the fields a client may sort it by (`Sort`): the declarations the paging contract reads (A-3477). It is
// one table, applied when the objects are listed, because the views are declared in thirty files whose other
// lines belong to other work; a view not in it is refused by the registry (A-3976).
var viewPaging = map[string]struct {
	Key  string
	From []string // the fields the id is made of, where no one field names a row
	Sort []string
}{
	"/system/user/session":             {"id", nil, []string{"id", "user", "via", "started", "last-active"}},
	"/system/health":                   {"id", nil, []string{"id", "severity", "since", "changed", "object"}},
	"/system/snapshot":                 {"name", nil, []string{"name", "created", "used", "dataset"}},
	"/system/health/sensor-reading":    {"sensor", nil, []string{"sensor", "type", "value"}},
	"/system/update/boot-environment":  {"name", nil, []string{"name", "version", "installed"}},
	"/system/update/history":           {"id", nil, []string{"id", "time"}},
	"/log":                             {"id", nil, []string{"time"}}, // the store is read newest first (A-4022)
	"/interface":                       {"name", nil, []string{"name", "type", "mtu", "mac-address", "rx-byte", "tx-byte"}},
	"/routing/bgp/session":             {"name", nil, []string{"name", "state", "uptime", "neighbor-as"}},
	"/system/disk/device":              {"disk", nil, []string{"disk", "type", "size", "health", "temperature"}},
	"/ip/dhcp-server/active":           {"address", nil, []string{"address", "status", "expires-after", "host-name"}},
	"/ipv6/dhcp-server/active":         {"address", nil, []string{"address", "status", "expires-after", "host-name"}},
	"/firewall/connection-log":         {"sequence", nil, []string{"sequence", "time", "event"}},
	"/firewall/history":                {"id", nil, []string{"time"}}, // read newest first, as /log (A-4803)
	"/firewall/listener":               {"name", nil, []string{"name", "protocol", "port"}},
	"/system/drift":                    {"object", nil, []string{"object", "since"}},
	"/system/addresses/stale-literals": {"id", nil, []string{"id", "object", "field"}},
	// The views below had no field that names a row. The live table's own number names a connection;
	// the rest are named by the fields that together are unique, each of which is fixed for the row's life.
	"/firewall/connection": {"connection-id", nil, []string{"connection-id", "protocol", "src-address", "src-port", "dst-address", "dst-port", "timeout", "age",
		"orig-bytes", "repl-bytes", "total-bytes", "orig-packets", "repl-packets", "orig-rate", "repl-rate", "orig-packet-rate", "repl-packet-rate"}},
	"/system/allocation":               {"id", []string{"pool", "number"}, []string{"id", "pool", "owner", "number", "state"}},
	"/system/health/history":           {"id", nil, []string{"id", "time", "kind", "severity"}},
	"/system/certificate/challenge":    {"id", []string{"certificate", "identifier", "type"}, []string{"id", "certificate", "identifier", "state", "started"}},
	"/routing/bgp/session/history":     {"id", []string{"peer", "start"}, []string{"id", "peer", "start", "end"}},
	"/routing/ospf/neighbor":           {"id", []string{"instance", "area", "router-id", "interface", "address"}, []string{"id", "instance", "state", "interface", "address"}},
	"/routing/bfd/session":             {"id", []string{"address", "interface", "session-type", "multihop"}, []string{"id", "address", "interface", "state", "last-change"}},
	"/ip/dhcp-client/lease-history":    {"id", []string{"interface", "acquired"}, []string{"id", "interface", "acquired", "ended"}},
	"/ipv6/dhcp-client/prefix-history": {"id", []string{"interface", "prefix", "acquired"}, []string{"id", "interface", "acquired", "ended"}},
	"/interface/pppoe-client/session":  {"id", []string{"client", "started"}, []string{"id", "client", "started", "ended"}},
	"/interface/l2tp-client/session":   {"id", []string{"client", "started"}, []string{"id", "client", "started", "ended"}},
	"/system/lldp/neighbor":            {"id", []string{"interface", "chassis-id", "port-id"}, []string{"id", "interface", "system-name", "last-seen"}},
	"/system/lldp/port":                {"interface", nil, []string{"interface", "state"}},
	"/ip/dns/dynamic-server":           {"owner", nil, []string{"owner"}},
	"/ip/dhcp-server/lease-history":    {"id", []string{"server", "address", "start"}, []string{"id", "server", "address", "start", "end"}},
	"/ipv6/dhcp-server/lease-history":  {"id", []string{"server", "address", "duid", "start"}, []string{"id", "server", "address", "start", "end"}},
}

// qf is one filter parameter of a view.
func qf(name, help string) schema.Field {
	return schema.Field{Name: name, Type: schema.String(128), Help: help}
}

// viewQueries are the filters each view reads from its query string, as its producer reads them (A-3551). The
// connection table's are those of its own print action. A filter is applied by the view, before any page is cut.
var viewQueries = map[string][]schema.Field{
	"/firewall/connection-log": {
		qf("src", "Only connections from this address or prefix."), qf("dst", "Only connections to this address or prefix."),
		qf("rule", "Only connections this rule allowed."), qf("event", "Only this event, such as new or destroy."),
		qf("from-zone", "Only connections that came from this zone."), qf("to-zone", "Only connections that go to this zone."),
		qf("since", "Only records with a sequence number after this one."),
		qf("newest", "Answer the newest this many start and denied records, newest first, each start with its end record folded in and whether its connection is still open: the History's read."),
		qf("from", "With newest: only records from this time on (RFC 3339)."), qf("until", "With newest: only records up to this time (RFC 3339)."),
	},
	"/firewall/history": {
		qf("from", "Only rows from this time on (RFC 3339)."), qf("until", "Only rows up to this time (RFC 3339)."),
		qf("src", "Only rows from this address or prefix."), qf("dst", "Only rows to this address or prefix."),
		qf("rule", "Only rows of this rule, by name."), qf("from-zone", "Only rows from this zone."), qf("to-zone", "Only rows to this zone."),
		qf("kind", "Only these kinds, comma separated: allowed (a connection), open (a connection still open), denied, packet."),
		qf("decision", "Only allowed or only denied."), qf("state", "Only open or only ended connections."),
		qf("protocol", "Only this protocol."), qf("port", "Only rows with this port on either side."), qf("interface", "Only rows in or out of this interface."),
		qf("nat", "yes, no, source, destination or both."),
	},
	"/firewall/listener":              {qf("exposure", "Only sockets with this exposure.")},
	"/ip/dhcp-server/active":          {qf("server", "Only this server's leases."), qf("address", "Only this address."), qf("mac-address", "Only this client hardware address.")},
	"/ipv6/dhcp-server/active":        {qf("server", "Only this server's leases."), qf("address", "Only this address."), qf("duid", "Only this client DUID.")},
	"/ip/dhcp-server/lease-history":   {qf("server", "Only this server."), qf("address", "Only this address."), qf("mac-address", "Only this client hardware address."), qf("at", "Only the binding in force at this time (RFC 3339): who had the address then.")},
	"/ipv6/dhcp-server/lease-history": {qf("server", "Only this server."), qf("address", "Only this address."), qf("duid", "Only this client DUID."), qf("at", "Only the binding in force at this time (RFC 3339): who had the address then.")},
	"/system/disk/device":             {qf("disk", "Only this disk, by name or by serial:<serial>.")},
	"/system/lldp/neighbor":           {qf("interface", "Only neighbours heard on this interface.")},
	"/system/health/history":          {qf("since", "Only records from this time on (RFC 3339)."), qf("kind", "Only this kind of alarm.")},
	"/system/update/boot-environment": {qf("name", "Only this boot environment.")},
	"/system/update/history":          {qf("result", "Only attempts with this result.")},
	"/ip/route":                       {qf("dst-address", "Only routes to this destination prefix; it also makes the read cheap on a big table."), qf("table", "Only this table, by name or number.")},
	"/ipv6/route":                     {qf("dst-address", "Only routes to this destination prefix; it also makes the read cheap on a big table."), qf("table", "Only this table, by name or number.")},
	"/interface/pppoe-client/session": {qf("client", "Only this client's session.")},
	"/interface/l2tp-client/session":  {qf("client", "Only this client's session.")},
	"/log": {
		qf("topic", "Only these topics, comma separated."), qf("action", "Only these actions, comma separated."), qf("object", "Only this object."),
		qf("event", "Only this event."), qf("program", "Only this program."), qf("text", "Only entries whose message holds this text."),
		qf("severity", "Only this severity and worse."), qf("since", "Only entries from this time on (RFC 3339)."), qf("until", "Only entries before this time (RFC 3339)."),
	},
}

func applyViewPaging(objs []*schema.Object) {
	for _, o := range objs {
		if p, ok := viewPaging[o.Path]; ok && o.View {
			o.ViewKey, o.ViewKeyFrom, o.Sort = p.Key, p.From, p.Sort
		}
		if q, ok := viewQueries[o.Path]; ok && (o.View || o.Path == "/ip/route" || o.Path == "/ipv6/route") && len(o.Query) == 0 {
			o.Query = q
		}
		if o.Path == firewall.ConnPath && len(o.Query) == 0 {
			o.Query = firewall.ConnQuery()
		}
	}
}
