//go:build linux

package nettest

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// More of TestEveryOSPFSetting's cases: OSPF's authentication (the neighbour is made to require it),
// the TTL and DS field of what is sent, what the neighbour learns from redistribution and from a default,
// and the kernel's table.

func ospfNeighbourState(e *ospfEnv, v string) string {
	if strings.Contains(e.section("show ospf neighbors", v), "Full") {
		return "Full"
	}
	return "none"
}

func ospfIfState(e *ospfEnv, v string) string {
	if s := ospfIf("lan0", "State")(e, v); s != "" {
		return s
	}
	return "none"
}

// ospfProtoLine is the instance's own line of show protocols, found by its row id.
func (e *ospfEnv) ospfProto(v string) []string {
	var out []string
	in := false
	for _, ln := range strings.Split(e.birdc("show protocols all"), "\n") {
		if strings.HasPrefix(ln, "1002-") {
			in = strings.Contains(strings.ToLower(ln), strings.ToLower(e.inst[v]))
		}
		if in {
			out = append(out, strings.TrimSpace(birdCode.ReplaceAllString(ln, "")))
		}
	}
	return out
}

func ospfProtoState(e *ospfEnv, v string) string {
	if p := e.ospfProto(v); len(p) > 0 {
		if f := strings.Fields(p[0]); len(f) > 3 && f[3] == "up" {
			return "up"
		}
	}
	return "off"
}

func ospfDescribed(want2, want3 string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		if label(e.ospfProto(v), "Description") == map[string]string{"2": want2, "3": want3}[v] {
			return "renamed"
		}
		return "not"
	}
}

// frrOSPFRoute is the neighbour's own route for a prefix that came from OSPF, or one field of it.
func frrOSPFRoute(p4, p6, key string) func(*ospfEnv, string) string {
	return func(e *ospfEnv, v string) string {
		prefix, cmd := p4, "show ip route "+p4+" json"
		if v == "3" {
			prefix, cmd = p6, "show ipv6 route "+p6+" json"
		}
		var m map[string][]map[string]any
		if json.Unmarshal([]byte(e.fr.vtysh(cmd)), &m) != nil {
			return "absent"
		}
		for _, r := range m[prefix] {
			if p := jpath(r, "protocol"); p == "ospf" || p == "ospf6" {
				if key == "" {
					return "present"
				}
				return jpath(r, key)
			}
		}
		return "absent"
	}
}

var dsRE = regexp.MustCompile(`(?:tos|class) (0x[0-9a-f]+)`)

// sentDS is the DS field of what the box sends, from a capture on the neighbour's side.
func sentDS(e *ospfEnv, v string) string {
	filter := "ip proto 89"
	if v == "3" {
		filter = "ip6 proto 89"
	}
	out, _ := e.fr.ns.Try("timeout", "15", "tcpdump", "-nn", "-l", "-v", "-Q", "in", "-c", "2", "-i", "n0", filter)
	if m := dsRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "none"
}

func kernelOSPFTable(e *ospfEnv, v string) string {
	flag, prefix := "-4", "198.51.100.128/25"
	if v == "3" {
		flag, prefix = "-6", "2001:db8:41::/64"
	}
	out := e.b.NS.IP(flag, "route", "show", "table", "all", "proto", "bird", prefix)
	switch {
	case !strings.Contains(out, prefix):
		return "absent"
	case strings.Contains(out, " table "):
		return "other"
	}
	return "main"
}

func frrOSPFAuth(on bool) func(*ospfEnv) {
	return func(e *ospfEnv) {
		if on {
			e.fr.vtyshAll("configure terminal", "interface n0", "ip ospf authentication message-digest", "ip ospf message-digest-key 5 md5 ospfkey")
			poll(120*time.Second, func() bool { return ospfNeighbourState(e, "2") == "none" })
			return
		}
		e.fr.vtyshAll("configure terminal", "interface n0", "no ip ospf authentication", "no ip ospf message-digest-key 5")
	}
}

func ospfCases2() []ospfCase {
	const ifp, ar, in = "/routing/ospf/interface", "/routing/ospf/area", "/routing/ospf/instance"
	redis := obj{"redistribute": []string{"connected"}}
	l4, l6 := "198.18.9.1/32", "2001:db8:99::1/128"
	auth := obj{"auth": "keyed-md5", "auth-key": "ospfkey", "auth-id": 5}
	without := func(k string) obj {
		o := obj{}
		for a, b := range auth {
			if a != k {
				o[a] = b
			}
		}
		return o
	}
	return []ospfCase{
		{field: "ttl-security", path: ifp, value: "yes", down: true, read: ospfNeighbourState, want: "none"},
		{field: "tx-class", path: ifp, value: 32, down: true, read: sentDS, want: "0x20"},
		{field: "auth", path: ifp, value: "keyed-md5", down: true, v2only: true, also: without("auth"), prep: frrOSPFAuth(true), unprep: frrOSPFAuth(false), read: ospfNeighbourState, want: "Full"},
		{field: "auth-key", path: ifp, value: "ospfkey", down: true, v2only: true, base: obj{"auth": "keyed-md5", "auth-id": 5, "auth-key": "wrongkey"}, prep: frrOSPFAuth(true), unprep: frrOSPFAuth(false), read: ospfNeighbourState, want: "Full"},
		{field: "auth-id", path: ifp, value: 5, down: true, v2only: true, base: without("auth-id"), prep: frrOSPFAuth(true), unprep: frrOSPFAuth(false), read: ospfNeighbourState, want: "Full"},
		{field: "disabled", path: ifp, value: true, down: true, read: ospfIfState, want: "none"},
		{field: "disabled", path: in, value: true, down: true, read: ospfProtoState, want: "off"},
		{field: "originate-default", path: in, value: "always", down: true, read: frrOSPFRoute("0.0.0.0/0", "::/0", ""), want: "present"},
		{field: "redistribute", path: in, value: []string{"connected"}, down: true, read: frrOSPFRoute(l4, l6, ""), want: "present"},
		{field: "redistribute-metric", path: in, value: 50, down: true, base: redis, read: frrOSPFRoute(l4, l6, "metric"), want: "50"},
		{field: "redistribute-metric-type", path: in, value: "1", down: true, base: redis, read: frrOSPFRoute(l4, l6, "metric"), want: "10010"},
		{field: "redistribute-tag", path: in, value: 77, down: true, base: redis, read: frrOSPFRoute(l4, l6, "tag"), want: "77"},
		// OSPF-FILTER-1: a chain named in an instance's filters has to reach BIRD. "none" rejects every route.
		{field: "in-filter", path: in, value: "none", down: true, read: kernelOSPFTable, want: "absent"},
		{field: "out-filter", path: in, value: "none", down: true, base: redis, read: frrOSPFRoute(l4, l6, ""), want: "absent"},
		{field: "instance-id", path: in, value: 7, v3only: true, down: true, read: ospfIf("lan0", "header"), want: "IID 7"},
		{field: "routing-table", path: in, value: "alt", down: true, read: kernelOSPFTable, want: "other"},
		{field: "name", path: in, value: "s2x", value3: "s3x", restore: "site2", restore3: "site3", down: true, read: ospfDescribed("s2x", "s3x"), want: "renamed"},
	}
}
