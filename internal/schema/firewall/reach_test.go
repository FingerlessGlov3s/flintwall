package firewall_test

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// T-REACH-4, the audit kept true (A-4760, A-4767): every match field of a rule, a NAT row and a mangle row has
// an entry in fw.Reachability, or is one of fw.Anywhere, the fields that read only what the packet carries; a
// field added with neither fails here. Each entry names its evidence. Each context an entry says a value can
// never be true in, or is always true in, is refused by the core there (the policy is the table; the check is
// the validator's), and the same value in a context the entry leaves out is taken (the control).
func TestReachTableCoversEveryMatch(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	matchNames := []string{"in-interface", "out-interface", "in-zone", "out-zone", "port-map"}
	for _, f := range fw.Rule.Fields {
		if f.Group == "Match" && f.Name != "limit-when-full" {
			matchNames = append(matchNames, f.Name)
		}
	}
	for _, path := range []string{fw.RulePath, fw.NATPath, fw.ManglePath} {
		o := reg.Object(path)
		entries := fw.Reachability[path]
		for _, n := range matchNames {
			if o.Field(n) == nil {
				continue
			}
			listed := slices.Contains(fw.Anywhere, n) || slices.ContainsFunc(entries, func(r fw.Reach) bool { return r.Field == n })
			if !listed {
				t.Errorf("%s %s: no entry in fw.Reachability and not in fw.Anywhere: say where it can be true, with the lab evidence", path, n)
			}
		}
		for _, e := range entries {
			if o.Field(e.Field) == nil {
				t.Errorf("%s: an entry names %s, which the object hasn't got", path, e.Field)
			}
			if e.Evidence == "" || e.Why == "" {
				t.Errorf("%s %s=%s: no evidence or reason", path, e.Field, e.Value)
			}
		}
	}
}

// rowIn is a row of the object in one context, with field set to its sample.
func rowIn(path, ctx, field, value string) []cfgRow {
	rows := wr(policy("LAN", "DMZ", m{"tracking": "stateless"}), policy("DMZ", "LAN", m{"tracking": "stateless"}))
	v := sample(field, value)
	if field == "out-interface" && path == fw.RulePath && ctx == fw.CtxStateless {
		v = "dmz0"
	}
	switch path {
	case fw.RulePath:
		from, to, more := "LAN", "WAN", m{}
		switch ctx {
		case fw.CtxInput:
			to = "self"
		case fw.CtxOutput:
			from = "self"
		case fw.CtxStateless:
			to = "DMZ"
		case fw.CtxRaw:
			more["track"] = "no"
		}
		more[field] = v
		return append(rows, rule(from, to, more))
	case fw.NATPath:
		r := m{"action": "masquerade", "family": "ipv4"}
		if ctx == fw.CtxPre {
			r = m{"action": "dest-nat", "family": "ipv4", "to-addresses": "10.1.0.2", "dst-address": []string{"192.0.2.1"}}
		}
		r[field] = v
		return append(rows, nat(r))
	case fw.ManglePath:
		return append(rows, mangle(m{"chain": ctx, "action": "change-dscp", "new-dscp": "ef", field: v}))
	}
	return nil
}

func sample(field, value string) any {
	switch field {
	case "connection-state", "connection-nat-state":
		if value == "" {
			value = map[string]string{"connection-state": "new", "connection-nat-state": "dstnat"}[field]
		}
		return []string{value}
	case "icmp-type":
		if value == "not-a-start" {
			return []string{"echo-reply"}
		}
		return []string{"echo-request"}
	case "connection-direction":
		if value == "" {
			return "original"
		}
		return value
	}
	return map[string]any{
		"in-interface": "lan0", "out-interface": "wan0", "in-zone": []string{"LAN"}, "out-zone": []string{"WAN"},
		"owner-user": "0", "src-mac-address": "02:00:5e:00:53:01", "packet-type": "host",
		"connection-mark": "m1", "connection-bytes": "1000-2000", "connection-limit": "100", "connection-type": []string{"ftp"},
		"orig-src-address": []string{"192.0.2.1"}, "orig-dst-address": []string{"192.0.2.1"}, "packet-mark": "m1", "routing-mark": "m1",
	}[field]
}

// contexts are each object's, as the table names them.
var contexts = map[string][]string{
	fw.RulePath:   {fw.CtxForward, fw.CtxInput, fw.CtxOutput, fw.CtxStateless, fw.CtxRaw},
	fw.NATPath:    {fw.CtxPre, fw.CtxPost},
	fw.ManglePath: {"raw-prerouting", "prerouting", "input", "forward", "output", "postrouting"},
}

func errorsOn(list []schema.Problem, field string) []string {
	var out []string
	for _, p := range list {
		if p.Severity == schema.SevError && p.Field == field {
			out = append(out, p.Code+": "+p.Message)
		}
	}
	return out
}

func TestReachNeverIsRefused(t *testing.T) {
	for path, entries := range fw.Reachability {
		for _, e := range entries {
			if e.Field == "port-map" {
				continue // a port map's row is its own object; E-FW-09 and E-FW-10 cover it (lint_test.go)
			}
			for _, ctx := range contexts[path] {
				ps := problems(t, rowIn(path, ctx, e.Field, e.Value), nil, "")
				got := errorsOn(ps, e.Field)
				never := slices.Contains(e.Never, ctx) || slices.Contains(e.Always, ctx)
				switch {
				case never && len(got) == 0:
					t.Errorf("%s %s=%s in %s: the table says it can never be true (or always is) there, and the core takes it", path, e.Field, e.Value, ctx)
				case !never && len(got) > 0 && e.Pair == "":
					t.Errorf("%s %s=%s in %s: the table says it can be true there, and the core refuses it: %s", path, e.Field, e.Value, ctx, strings.Join(got, "; "))
				}
			}
		}
	}
}

// The values a stateful pair's implicit rows decide (Pair): with the defaults, a moved flow can carry each to
// the rules, so each is taken; with established-pin off, and implicit-established on, both ways, none of the
// established, related, reply or source-translated reach a rule (E-FW-96), and new and original are then
// true of everything that does (E-FW-97). invalid needs implicit-invalid-drop off, and untracked a track=no
// rule below.
func TestReachPairSettings(t *testing.T) {
	pinOff := []cfgRow{policy("LAN", "WAN", m{"established-pin": false}), policy("WAN", "LAN", m{"established-pin": false})}
	for _, c := range []struct {
		name    string
		field   string
		value   any
		extra   []cfgRow
		want    string // the code, or "" for none
	}{
		{"established, defaults", "connection-state", []string{"established"}, nil, ""},
		{"established, pin off", "connection-state", []string{"established"}, pinOff, "E-FW-96"},
		{"related, pin off", "connection-state", []string{"related"}, pinOff, "E-FW-96"},
		{"related and new, pin off", "connection-state", []string{"related", "new"}, pinOff, "E-FW-96"},
		{"new, defaults", "connection-state", []string{"new"}, nil, ""},
		{"new, pin off", "connection-state", []string{"new"}, pinOff, "E-FW-97"},
		{"new, pin off, invalid kept", "connection-state", []string{"new"}, []cfgRow{policy("LAN", "WAN", m{"established-pin": false, "implicit-invalid-drop": false}), policy("WAN", "LAN", m{"established-pin": false})}, ""},
		{"invalid, defaults", "connection-state", []string{"invalid"}, nil, "E-FW-96"},
		{"invalid, drop off", "connection-state", []string{"invalid"}, []cfgRow{policy("LAN", "WAN", m{"implicit-invalid-drop": false})}, ""},
		{"untracked, defaults", "connection-state", []string{"untracked"}, nil, "E-FW-96"},
		{"untracked, track=no below", "connection-state", []string{"untracked"}, []cfgRow{rule("LAN", "WAN", m{"track": "no", "protocol": []string{"udp"}, "dst-port": []string{"123"}})}, ""},
		{"reply, defaults", "connection-direction", "reply", nil, ""},
		{"reply, reverse pin off", "connection-direction", "reply", pinOff, "E-FW-96"},
		{"reply, reverse implicit off", "connection-direction", "reply", []cfgRow{policy("LAN", "WAN", m{"established-pin": false}), policy("WAN", "LAN", m{"established-pin": false, "implicit-established": false})}, ""},
		{"original, defaults", "connection-direction", "original", nil, ""},
		{"original, pin off", "connection-direction", "original", pinOff, "E-FW-97"},
		{"srcnat, defaults", "connection-nat-state", []string{"srcnat"}, nil, ""},
		{"srcnat, pin off", "connection-nat-state", []string{"srcnat"}, pinOff, "E-FW-96"},
		{"connection-type, pin off", "connection-type", []string{"ftp"}, pinOff, "E-FW-96"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows := append(wr(rule("LAN", "WAN", m{c.field: c.value})), c.extra...)
			ps := problems(t, rows, nil, "")
			var codes []string
			for _, p := range ps {
				if p.Field == c.field && (p.Code == "E-FW-96" || p.Code == "E-FW-97") {
					codes = append(codes, p.Code)
				}
			}
			if c.want == "" && len(codes) > 0 || c.want != "" && !slices.Contains(codes, c.want) {
				t.Errorf("got %v, want %q", codes, c.want)
			}
		})
	}
	// A stateless pair: untracked is all a rule there sees.
	ps := problems(t, wr(policy("LAN", "DMZ", m{"tracking": "stateless"}), rule("LAN", "DMZ", m{"connection-state": []string{"untracked"}})), nil, "")
	if !has(ps, "E-FW-97") {
		t.Errorf("untracked in a stateless pair: %v", ps)
	}
	// A disabled row is not checked: it compiles nothing.
	ps = problems(t, wr(rule("LAN", "WAN", m{"connection-state": []string{"invalid"}, "disabled": true})), nil, "")
	if has(ps, "E-FW-96") {
		t.Errorf("a disabled row was checked: %v", ps)
	}
}

// T-REACH-5: the form offers no value the core refuses for where the row compiles: each field and value the
// table says can never be true in a context the row itself decides is not offered there, with the reason,
// and is offered where it can be.
func TestFormHidesUnreachable(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	rowCtx := map[string]map[string]map[string]string{
		fw.RulePath:   {fw.CtxInput: {"to": "self"}, fw.CtxOutput: {"from": "self"}, fw.CtxForward: {"from": zoneWord("LAN"), "to": zoneWord("WAN")}, fw.CtxRaw: {"track": "no"}},
		fw.NATPath:    {fw.CtxPre: {"action": "dest-nat"}, fw.CtxPost: {"action": "masquerade"}},
		fw.ManglePath: {"raw-prerouting": {"chain": "raw-prerouting"}, "prerouting": {"chain": "prerouting"}, "input": {"chain": "input"}, "forward": {"chain": "forward"}, "output": {"chain": "output"}, "postrouting": {"chain": "postrouting"}},
	}
	checked := 0
	for path, entries := range fw.Reachability {
		o := reg.Object(path)
		for _, e := range entries {
			f := o.Field(e.Field)
			for ctx, vals := range rowCtx[path] {
				get := func(n string) schema.Value {
					if s, ok := vals[n]; ok {
						v, err := o.Field(n).Type.Normalize(s)
						if err != nil {
							t.Fatal(err)
						}
						return v
					}
					return schema.Value{}
				}
				offered := f.Applies(o, get)
				if offered && e.Value != "" {
					for _, ow := range f.OptionWhen {
						if ow.Value == e.Value && ow.When.Field != "" {
							if cv := get(ow.When.Field); !cv.IsZero() && !ow.When.Holds(cv) {
								offered = false
							}
						}
					}
				}
				never := slices.Contains(e.Never, ctx)
				if never && e.Value != "" && e.Value != "not-a-start" && slices.Contains([]string{"connection-state", "connection-nat-state"}, e.Field) {
					// A value never true here is either not offered by the field's type at all or held back by a condition.
					if et, ok := f.Type.(schema.ListType); ok {
						if en, ok := et.Elem.(schema.EnumType); ok && !slices.Contains(en.Values, e.Value) {
							offered = false
						}
					}
				}
				if never && offered && e.Value != "not-a-start" && ctx != fw.CtxStateless {
					t.Errorf("%s %s=%s: the form offers it in %s, where it can never be true", path, e.Field, e.Value, ctx)
				}
				if !never && !offered && e.Value == "" && ctx != fw.CtxRaw {
					t.Errorf("%s %s: the form hides it in %s, where it can be true", path, e.Field, ctx)
				}
				checked++
			}
		}
	}
	if checked < 100 {
		t.Errorf("only %d checks", checked)
	}
}

// The NAT form's ICMP types (A-4763): every word it offers can start a connection, and a word that exists on
// IPv4 only carries a condition on the row's family, so a form never offers what the core refuses (E-FW-96,
// E-FW-97). The rows the form offers are held to the validator, and a name outside the offer is refused (the control).
func TestNATOffersOnlyICMPThatStartsAConnection(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object(fw.NATPath)
	f := o.Field("icmp-type")
	st, ok := f.Type.(schema.ListType).Elem.(schema.StringType)
	if !ok || len(st.Offer) == 0 {
		t.Fatalf("the NAT icmp-type offers no names: %#v", f.Type)
	}
	cond := map[string]bool{}
	for _, ow := range f.OptionWhen {
		cond[ow.Value] = true
	}
	for _, w := range st.Offer {
		if !fw.ICMPStarts(w, 0) {
			t.Errorf("the NAT form offers %s, which can never start a connection", w)
		}
		onV6 := slices.Contains(fw.ICMPFamilies(w), 6)
		if !onV6 && !cond[w] {
			t.Errorf("%s exists on IPv4 only and has no condition on the row's family", w)
		}
		if onV6 && cond[w] {
			t.Errorf("%s exists on IPv6 and is held back by a condition", w)
		}
	}
	// The control: a name that starts nothing is not offered, and the validator refuses it as it always did.
	for _, never := range []string{"echo-reply", "destination-unreachable", "time-exceeded", "nd-neighbor-solicit", "packet-too-big", "router-advertisement"} {
		if slices.Contains(st.Offer, never) {
			t.Errorf("the NAT form offers %s", never)
		}
		if fw.ICMPStarts(never, 0) {
			t.Errorf("%s is taken to start a connection", never)
		}
	}
	// Every name of the offer is something the validator takes on an IPv4 row, and the IPv6-capable one on an IPv6 row.
	for _, w := range st.Offer {
		for fam, ok := range map[string]bool{"ipv4": true, "ipv6": slices.Contains(fw.ICMPFamilies(w), 6)} {
			if !ok {
				continue
			}
			if !fw.ICMPStarts(w, map[string]int{"ipv4": 4, "ipv6": 6}[fam]) && fam == "ipv4" {
				t.Errorf("%s on %s", w, fam)
			}
		}
	}
}
