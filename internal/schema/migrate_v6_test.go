//go:build !schematest

package schema

import (
	"reflect"
	"strings"
	"testing"
)

// T-FW-PORTGONE: the version 6 migration of the removed either-port match (A-5072). Each case is a row as
// version 5 stored it, and the rows version 6 must hold, written out here. IPv4 and IPv6 rows both.
func TestMigrateV6SplitsTheEitherPortMatch(t *testing.T) {
	const id = "01J0000000000000000000R001"
	v4 := func(f m) m { f["family"] = "ipv4"; f["src-address"] = l("192.0.2.0/24"); return f }
	v6 := func(f m) m { f["family"] = "ipv6"; f["src-address"] = l("2001:db8::/32"); return f }
	for _, c := range []struct {
		name  string
		path  string
		in    m
		first m // the row that was there
		next  m // the row made after it, nil for none
	}{
		{"udp, IPv4", "/firewall/rule", v4(m{"protocol": l("udp"), "port": l("53")}),
			v4(m{"protocol": l("udp"), "src-port": l("53")}), v4(m{"protocol": l("udp"), "dst-port": l("53")})},
		{"udp, IPv6", "/firewall/rule", v6(m{"protocol": l("udp"), "port": l("53", "5000-5100")}),
			v6(m{"protocol": l("udp"), "src-port": l("53", "5000-5100")}), v6(m{"protocol": l("udp"), "dst-port": l("53", "5000-5100")})},
		{"a name is suffixed on both, and kept whole when it is one row", "/firewall/rule", v4(m{"name": "dns-in", "protocol": l("udp"), "port": l("53")}),
			v4(m{"name": "dns-in-src", "protocol": l("udp"), "src-port": l("53")}), v4(m{"name": "dns-in-dst", "protocol": l("udp"), "dst-port": l("53")})},
		{"a long name keeps its suffix", "/firewall/rule", v6(m{"name": strings.Repeat("n", 32), "protocol": l("udp"), "port": l("53")}),
			v6(m{"name": strings.Repeat("n", 28) + "-src", "protocol": l("udp"), "src-port": l("53")}), v6(m{"name": strings.Repeat("n", 28) + "-dst", "protocol": l("udp"), "dst-port": l("53")})},
		{"a name of a row negated alone is kept", "/firewall/rule", v6(m{"name": "no-smtp", "protocol": l("tcp"), "port": l("!25")}),
			v6(m{"name": "no-smtp", "protocol": l("tcp"), "src-port": l("!25"), "dst-port": l("!25")}), nil},
		{"a disabled row stays disabled on both", "/firewall/rule", v6(m{"protocol": l("tcp"), "port": l("22"), "disabled": true}),
			v6(m{"protocol": l("tcp"), "src-port": l("22"), "disabled": true}), v6(m{"protocol": l("tcp"), "dst-port": l("22"), "disabled": true})},
		{"negated and plain", "/firewall/rule", v4(m{"protocol": l("tcp"), "port": l("80", "!8080")}),
			v4(m{"protocol": l("tcp"), "src-port": l("80", "!8080"), "dst-port": l("!8080")}), v4(m{"protocol": l("tcp"), "dst-port": l("80", "!8080"), "src-port": l("!8080")})},
		{"negated alone is one row, on both", "/firewall/rule", v6(m{"protocol": l("tcp"), "port": l("!25")}),
			v6(m{"protocol": l("tcp"), "src-port": l("!25"), "dst-port": l("!25")}), nil},
		{"nat", "/firewall/nat", v4(m{"action": "dest-nat", "protocol": l("tcp"), "port": l("8443")}),
			v4(m{"action": "dest-nat", "protocol": l("tcp"), "src-port": l("8443")}), v4(m{"action": "dest-nat", "protocol": l("tcp"), "dst-port": l("8443")})},
		{"mangle", "/firewall/mangle", m{"chain": "forward", "protocol": l("udp"), "port": l("5060")},
			m{"chain": "forward", "protocol": l("udp"), "src-port": l("5060")}, m{"chain": "forward", "protocol": l("udp"), "dst-port": l("5060")}},
		{"control: a port of its own on the row is untouched", "/firewall/rule", v4(m{"protocol": l("udp"), "dst-port": l("53")}),
			v4(m{"protocol": l("udp"), "dst-port": l("53")}), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			objects := map[string]any{c.path: []any{
				map[string]any{"id": id, "pos": "m1abc", "fields": c.in},
				map[string]any{"id": "01J0000000000000000000R002", "pos": "m1abc1", "fields": m{"protocol": l("icmp")}},
				map[string]any{"id": "01J0000000000000000000R003", "pos": "n", "fields": m{"protocol": l("tcp")}},
			}}
			if err := Migrate(objects, 5, 6, Migrations); err != nil {
				t.Fatal(err)
			}
			rows := objects[c.path].([]any)
			want := 3
			if c.next != nil {
				want = 4
			}
			if len(rows) != want {
				t.Fatalf("%d rows, want %d", len(rows), want)
			}
			first := rows[0].(map[string]any)
			ff := first["fields"].(map[string]any)
			note := ff["comment"]
			if c.first["comment"] == nil && c.name != "control: a port of its own on the row is untouched" {
				if s, _ := note.(string); !strings.HasPrefix(s, SplitNote+" ") {
					t.Errorf("the comment doesn't say it was split: %v", note)
				}
				delete(ff, "comment")
			}
			if first["id"] != id || first["pos"] != "m1abc" || !reflect.DeepEqual(ff, map[string]any(c.first)) {
				t.Errorf("first row\n got %v\nwant %v", ff, c.first)
			}
			if c.next == nil {
				if rows[1].(map[string]any)["id"] != "01J0000000000000000000R002" {
					t.Errorf("the next row was displaced: %v", rows[1])
				}
				return
			}
			second := rows[1].(map[string]any)
			sf := second["fields"].(map[string]any)
			if s, _ := sf["comment"].(string); !strings.HasPrefix(s, SplitNote+" ") {
				t.Errorf("the second row's comment: %v", sf["comment"])
			}
			delete(sf, "comment")
			if !reflect.DeepEqual(sf, map[string]any(c.next)) {
				t.Errorf("second row\n got %v\nwant %v", sf, c.next)
			}
			sid, _ := second["id"].(string)
			if !ValidID(sid) || sid == id {
				t.Errorf("the second row's id %q", sid)
			}
			// It sits right after the first, before the row whose position starts with the first's.
			pos, _ := second["pos"].(string)
			if !ValidPos(pos) || !(pos > "m1abc" && pos < "m1abc1") {
				t.Errorf("the second row's position %q is not between m1abc and m1abc1", pos)
			}
			if rows[2].(map[string]any)["id"] != "01J0000000000000000000R002" || rows[3].(map[string]any)["id"] != "01J0000000000000000000R003" {
				t.Errorf("the rows after it moved")
			}
		})
	}
}

// Reading the same old config twice gives the same rows, so a replicated or retained config never differs by
// the read.
func TestMigrateV6IsDeterministic(t *testing.T) {
	build := func() map[string]any {
		return map[string]any{"/firewall/rule": []any{map[string]any{"id": "01J0000000000000000000R001", "pos": "m1abc", "fields": m{"protocol": l("udp"), "port": l("53")}}}}
	}
	a, b := build(), build()
	if err := Migrate(a, 5, 6, Migrations); err != nil {
		t.Fatal(err)
	}
	Migrate(b, 5, 6, Migrations)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("two reads differ:\n%v\n%v", a, b)
	}
}

// A row that cannot become two rows meaning the same is disabled with the port in its comment, and is never
// widened; the control is the same row without the clash, which is split.
func TestMigrateV6RowThatCannotBeSplit(t *testing.T) {
	for _, c := range []struct {
		name string
		in   m
		ok   bool
	}{
		{"own dst-port", m{"protocol": l("udp"), "port": l("53"), "dst-port": l("5353")}, false},
		{"own src-port", m{"protocol": l("udp"), "port": l("53"), "src-port": l("1024-65535")}, false},
		{"a service", m{"port": l("53"), "dst-service": l("dns")}, false},
		{"negated, with a service", m{"port": l("!53"), "src-service": l("dns")}, false},
		{"control: a negated own port is combined", m{"protocol": l("udp"), "port": l("53"), "dst-port": l("!5353")}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			objects := map[string]any{"/firewall/rule": []any{map[string]any{"id": "01J0000000000000000000R001", "pos": "m1abc", "fields": c.in}}}
			if err := Migrate(objects, 5, 6, Migrations); err != nil {
				t.Fatal(err)
			}
			rows := objects["/firewall/rule"].([]any)
			f := rows[0].(map[string]any)["fields"].(map[string]any)
			if _, has := f["port"]; has {
				t.Errorf("port is still there: %v", f)
			}
			if c.ok {
				if len(rows) != 2 || f["disabled"] != nil {
					t.Errorf("the control was not split: %d rows, %v", len(rows), f)
				}
				return
			}
			s, _ := f["comment"].(string)
			if len(rows) != 1 || f["disabled"] != true || !strings.HasPrefix(s, SplitNote) || !strings.Contains(s, "port="+strings.Join(fieldStrings(c.in["port"]), ",")) {
				t.Errorf("%d rows, disabled=%v, comment %q", len(rows), f["disabled"], s)
			}
		})
	}
}

// A text row and a staged change that still use port are refused, with the way to write it; the neighbouring
// rows are accepted.
func TestMigrateV6TextAndStagedRefusePort(t *testing.T) {
	if err := MigrateTextRowV6("/firewall/rule", map[string]string{"protocol": "udp", "port": "53"}); err == nil || !strings.Contains(err.Error(), "src-port") {
		t.Errorf("text row with port: %v", err)
	}
	if err := MigrateTextRowV6("/firewall/rule", map[string]string{"protocol": "udp", "dst-port": "53"}); err != nil {
		t.Errorf("text row, control: %v", err)
	}
	if err := MigrateTextRowV6("/system/service/ssh", map[string]string{"port": "22"}); err != nil {
		t.Errorf("text row of another object's own port: %v", err)
	}
	in := StagedChange{Path: "/firewall/rule", ID: "01J0000000000000000000R001", Set: map[string]any{"port": []any{"53"}}}
	if _, err := MigrateStaged([]StagedChange{in}, 5, nil); err == nil || !strings.Contains(err.Error(), "src-port") {
		t.Errorf("staged set of port: %v", err)
	}
	if _, err := MigrateStaged([]StagedChange{{Path: "/firewall/rule", ID: in.ID, Unset: []string{"port"}}}, 5, nil); err == nil {
		t.Errorf("staged unset of port was accepted")
	}
	if _, err := MigrateStaged([]StagedChange{{Path: "/firewall/rule", ID: in.ID, Set: map[string]any{"dst-port": []any{"53"}}}}, 5, nil); err != nil {
		t.Errorf("staged, control: %v", err)
	}
	if _, err := MigrateStaged([]StagedChange{{Path: "/system/service/ssh", ID: "singleton", Set: map[string]any{"port": []any{"22"}}}}, 5, nil); err != nil {
		t.Errorf("staged port of the ssh service: %v", err)
	}
}
