//go:build !schematest

package schema

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// T-REACH-2: the version 5 migration on each kind of row, IPv4 and IPv6 (A-4764). Each case is a row as
// version 4 stored it and the row version 5 must hold, written out here: a condition that was always true is
// dropped, a list item that was never true is dropped from the list, and a row left with a condition that
// could never be true is disabled with the condition in its comment. A row the change does not touch is
// carried as it was (the controls).
func TestMigrateV5Rows(t *testing.T) {
	disabled := func(m map[string]any, note string) map[string]any {
		m["disabled"] = true
		m["comment"] = UpgradeNote + " " + note + "."
		return m
	}
	for _, c := range []struct {
		name       string
		path       string
		in, want   map[string]any
	}{
		{"nat original is always true", "/firewall/nat", m{"action": "masquerade", "family": "ipv4", "connection-direction": "original"}, m{"action": "masquerade", "family": "ipv4"}},
		{"nat reply never", "/firewall/nat", m{"action": "masquerade", "family": "ipv6", "connection-direction": "reply"},
			disabled(m{"action": "masquerade", "family": "ipv6"}, "connection-direction=reply could never match on a NAT row, which sees only a connection's first packet")},
		{"nat state keeps new", "/firewall/nat", m{"action": "source-nat", "family": "ipv4", "connection-state": l("new", "established", "invalid")}, m{"action": "source-nat", "family": "ipv4", "connection-state": l("new")}},
		{"nat state established alone", "/firewall/nat", m{"action": "masquerade", "family": "ipv6", "connection-state": l("established")},
			disabled(m{"action": "masquerade", "family": "ipv6"}, "connection-state=established could never match on a NAT row, which sees only a connection's first packet")},
		{"nat srcnat never", "/firewall/nat", m{"action": "masquerade", "family": "ipv4", "connection-nat-state": l("srcnat", "dstnat")}, m{"action": "masquerade", "family": "ipv4", "connection-nat-state": l("dstnat")}},
		{"nat dstnat on dest-nat", "/firewall/nat", m{"action": "dest-nat", "family": "ipv6", "connection-nat-state": l("dstnat")},
			disabled(m{"action": "dest-nat", "family": "ipv6"}, "connection-nat-state=dstnat could never match on a NAT row: nothing is source-translated before it, and a destination-side row is what would translate the destination")},
		{"nat owner on redirect", "/firewall/nat", m{"action": "redirect", "family": "ipv4", "owner-user": "0"},
			disabled(m{"action": "redirect", "family": "ipv4"}, "owner-user=0 could never match on a destination-side NAT row: a packet that arrives has no local socket")},
		{"nat owner on masquerade, control", "/firewall/nat", m{"action": "masquerade", "family": "ipv4", "owner-user": "0"}, m{"action": "masquerade", "family": "ipv4", "owner-user": "0"}},
		{"nat icmp reply never, v4", "/firewall/nat", m{"action": "masquerade", "family": "ipv4", "icmp-type": l("echo-reply", "0")},
			disabled(m{"action": "masquerade", "family": "ipv4"}, "icmp-type=echo-reply,0 could never match on a NAT row, which sees only the packet that starts a connection")},
		{"nat icmp request kept, v6 by number", "/firewall/nat", m{"action": "masquerade", "family": "ipv6", "icmp-type": l("128", "129", "!packet-too-big")}, m{"action": "masquerade", "family": "ipv6", "icmp-type": l("128")}},
		{"nat icmp 8 is not a v6 start", "/firewall/nat", m{"action": "masquerade", "family": "ipv6", "icmp-type": l("8")},
			disabled(m{"action": "masquerade", "family": "ipv6"}, "icmp-type=8 could never match on a NAT row, which sees only the packet that starts a connection")},
		{"rule from self packet-type host", "/firewall/rule", m{"from": "self", "to": "01J0000000000000000000Z002", "packet-type": "host"}, m{"from": "self", "to": "01J0000000000000000000Z002"}},
		{"rule from self multicast", "/firewall/rule", m{"from": "self", "to": "01J0000000000000000000Z002", "packet-type": "multicast"},
			disabled(m{"from": "self", "to": "01J0000000000000000000Z002"}, "packet-type=multicast could never match on a rule from self: the box's own packets are all host")},
		{"rule from self mac", "/firewall/rule", m{"from": "self", "to": "01J0000000000000000000Z002", "src-mac-address": "!02:00:5e:00:53:01"},
			disabled(m{"from": "self", "to": "01J0000000000000000000Z002"}, "src-mac-address=!02:00:5e:00:53:01 could never match on a rule from self: the box's own packets have no link-layer header")},
		{"rule mac in a zone pair, control", "/firewall/rule", m{"from": "01J0000000000000000000Z001", "to": "01J0000000000000000000Z002", "src-mac-address": "02:00:5e:00:53:01"}, m{"from": "01J0000000000000000000Z001", "to": "01J0000000000000000000Z002", "src-mac-address": "02:00:5e:00:53:01"}},
		{"rule to self srcnat", "/firewall/rule", m{"from": "01J0000000000000000000Z001", "to": "self", "connection-nat-state": l("srcnat")},
			disabled(m{"from": "01J0000000000000000000Z001", "to": "self"}, "connection-nat-state=srcnat could never match on a rule to self: nothing is source-translated before it is delivered to the box")},
		{"rule track untracked", "/firewall/rule", m{"from": "01J0000000000000000000Z001", "to": "01J0000000000000000000Z002", "track": "no", "connection-state": l("untracked")},
			disabled(m{"from": "01J0000000000000000000Z001", "to": "01J0000000000000000000Z002", "track": "no"}, "connection-state=untracked could never match on a rule at raw priority, ahead of the notrack decision")},
		{"rule log-connection renamed", "/firewall/rule", m{"from": "01J0000000000000000000Z001", "to": "01J0000000000000000000Z002", "log-connection": "both"}, m{"from": "01J0000000000000000000Z001", "to": "01J0000000000000000000Z002", "record-connections": "both"}},
		{"mangle output packet-type host", "/firewall/mangle", m{"chain": "output", "packet-type": "host"}, m{"chain": "output"}},
		{"mangle forward owner", "/firewall/mangle", m{"chain": "forward", "owner-user": "root", "comment": "mine"},
			func() map[string]any {
				r := m{"chain": "forward", "disabled": true}
				r["comment"] = UpgradeNote + " owner-user=root could never match in forward: only the box's own traffic, and what is delivered to its sockets, has a local socket. Its comment was: mine"
				return r
			}()},
		{"mangle raw untracked", "/firewall/mangle", m{"chain": "raw-prerouting", "connection-state": l("untracked")},
			disabled(m{"chain": "raw-prerouting"}, "connection-state=untracked could never match in raw-prerouting, ahead of the notrack decision")},
		{"mangle prerouting untracked, control", "/firewall/mangle", m{"chain": "prerouting", "connection-state": l("untracked")}, m{"chain": "prerouting", "connection-state": l("untracked")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			objects := map[string]any{c.path: []any{map[string]any{"id": "01J0000000000000000000R001", "fields": c.in}}}
			if err := Migrate(objects, 4, 5, Migrations); err != nil {
				t.Fatal(err)
			}
			got := objects[c.path].([]any)[0].(map[string]any)["fields"]
			if !reflect.DeepEqual(got, c.want) {
				gj, _ := json.Marshal(got)
				wj, _ := json.Marshal(c.want)
				t.Errorf("\n got %s\nwant %s", gj, wj)
			}
		})
	}
}

type m = map[string]any

func l(s ...string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

// A text export's row and a staged change go through the same rules.
func TestMigrateV5TextAndStaged(t *testing.T) {
	row := map[string]string{"action": "masquerade", "family": "ipv6", "connection-direction": "reply", "comment": `a "quoted" note`}
	if err := MigrateTextRowV5("/firewall/nat", row); err != nil {
		t.Fatal(err)
	}
	if row["disabled"] != "yes" || !strings.HasPrefix(row["comment"], UpgradeNote+" ") || !strings.HasSuffix(row["comment"], `Its comment was: a "quoted" note`) || strings.HasPrefix(row["comment"], `"`) || row["connection-direction"] != "" {
		t.Errorf("text row: %v", row)
	}
	kept := map[string]string{"action": "masquerade", "family": "ipv4", "connection-state": "new,established"}
	MigrateTextRowV5("/firewall/nat", kept)
	if kept["connection-state"] != "new" || kept["disabled"] != "" {
		t.Errorf("text row, control: %v", kept)
	}
	ren := map[string]string{"log-connection": "start"}
	MigrateTextRowV5("/firewall/rule", ren)
	if ren["record-connections"] != "start" || ren["log-connection"] != "" {
		t.Errorf("text rename: %v", ren)
	}
	out, err := MigrateStaged([]StagedChange{
		{Path: "/firewall/nat", ID: "01J0000000000000000000N001", Set: map[string]any{"action": "dest-nat", "owner-user": "0"}},
		{Path: "/firewall/rule", ID: "01J0000000000000000000R001", Set: map[string]any{"log-connection": "no"}, Unset: []string{"log-connection"}},
	}, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Set["disabled"] != true || out[0].Set["owner-user"] != nil {
		t.Errorf("staged NAT: %v", out[0].Set)
	}
	if out[1].Set["record-connections"] != "no" || len(out[1].Unset) != 1 || out[1].Unset[0] != "record-connections" {
		t.Errorf("staged rename: %v %v", out[1].Set, out[1].Unset)
	}
}
