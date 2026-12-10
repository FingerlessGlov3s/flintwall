package all

import (
	"regexp"
	"sort"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// The status vocabulary (A-3462). The test below holds every status field that looks like a time, a number, an address or a state
// to a typed kind, or to a reason in statusText that it is text.
// does a listed field that no longer needs to be there.

var statusNeedsKind = []*regexp.Regexp{
	regexp.MustCompile(`(^|-)at$|^last-|^since$|-since$|^expires|^started$|^created$|^updated$`),
	regexp.MustCompile(`^uptime$|(^|-)age$|-for$|-left$|-remaining$|^duration$|(^|-)lifetime$|^elapsed`),
	regexp.MustCompile(`bytes|(^|-)size$|^memory|(^|-)rate$`),
	regexp.MustCompile(`(^|-)(address|addresses|gateway|ip|next-hop|prefix|prefixes)$`),
	regexp.MustCompile(`^state$|^status$|-state$`),
	regexp.MustCompile(`(^|-)(count|entries|sessions|routes)$`),
}

// statusTextByNature are status fields whose name looks like a state but whose value is a message.
var statusTextByNature = map[string]bool{"core-state": true}

// statusNeedsTyping says a status field is declared with a kind the typed vocabulary replaces: an
// untyped number, or text that is named like a time, a length, a rate, a byte count, an address or
// a state.
func statusNeedsTyping(f schema.StatusField) bool {
	if statusTextByNature[f.Name] {
		return false
	}
	switch f.Type.Kind() {
	case "int", "size", "rate":
		return true
	}
	t := schema.Unwrap(f.Type)
	if l, ok := t.(schema.ListType); ok {
		if l.Format == "lines" {
			return false
		}
		t = l.Elem
	}
	if t.Kind() != "string" {
		return false
	}
	for _, re := range statusNeedsKind {
		if re.MatchString(f.Name) {
			return true
		}
	}
	return false
}

func statusFieldKeys(t *testing.T) (map[string]schema.StatusField, []string) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]schema.StatusField{}
	var keys []string
	for _, p := range reg.Paths() {
		for _, f := range reg.Object(p).Status {
			k := p + " " + f.Name
			all[k] = f
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return all, keys
}

// TestStatusTyped holds every status field to a typed kind (A-3462): one that looks like a number, a time,
// a length of time, an address or a state and is declared as text or a bare integer fails, unless it is
// listed in statusText as text by nature, with the reason. The list of fields not yet converted that this
// test began with was emptied and deleted in the last chunk.
func TestStatusTyped(t *testing.T) {
	fields, keys := statusFieldKeys(t)
	for _, k := range keys {
		if statusNeedsTyping(fields[k]) && statusText[k] == "" {
			t.Errorf("%s (%s) needs a typed status kind: a gauge, counter, timespan, time, state, address or bool, or a line in statusText saying why it is text", k, fields[k].Type.Kind())
		}
	}
	// A field listed as text by nature exists and is still text: a typed field is taken off the list.
	for k, why := range statusText {
		f, ok := fields[k]
		switch {
		case !ok:
			t.Errorf("%s is listed as text by nature and is not a status field", k)
		case !statusNeedsTyping(f):
			t.Errorf("%s is listed as text by nature (%s) and is typed or no longer looks like one: remove it", k, why)
		}
	}
	t.Logf("%d status fields, %d of them text by nature", len(keys), len(statusText))
}

// Every unit a status type names is on the closed list.
func TestStatusUnitsClosed(t *testing.T) {
	fields, keys := statusFieldKeys(t)
	units := 0
	var walk func(k string, m schema.TypeMeta)
	walk = func(k string, m schema.TypeMeta) {
		switch m.Kind {
		case "gauge", "counter", "timespan":
			units++
			if !schema.StatusUnitKnown(m.Unit) {
				t.Errorf("%s: unit %q is not in schema.StatusUnits", k, m.Unit)
			}
			if m.Kind == "timespan" && m.Unit != "s" && m.Unit != "ms" {
				t.Errorf("%s: a timespan counts in s or ms, not %q", k, m.Unit)
			}
		}
		if m.Elem != nil {
			walk(k, *m.Elem)
		}
		for _, f := range m.Fields {
			walk(k+"."+f.Name, f.Type)
		}
	}
	for _, k := range keys {
		walk(k, fields[k].Type.Meta())
	}
	if !schema.StatusUnitKnown("bytes") || schema.StatusUnitKnown("furlongs") {
		t.Fatal("the unit list check does not tell a unit from a made-up one")
	}
	t.Logf("%d typed status fields carry a unit", units)
}

// The rules of A-3463: what a trigger condition reads must keep working.
func TestWatchableTypes(t *testing.T) {
	fields, keys := statusFieldKeys(t)
	for _, k := range keys {
		f := fields[k]
		if !f.Watchable {
			continue
		}
		m := f.Type.Meta()
		switch m.Kind {
		case "time":
			t.Errorf("%s: a time field is never watchable", k)
		case "timespan":
			if m.Unit != "s" {
				t.Errorf("%s: a watchable timespan is declared in seconds, not %q", k, m.Unit)
			}
		case "gauge", "counter":
			if m.Places > 0 {
				t.Errorf("%s: a watchable number is a whole number", k)
			}
		}
	}
}

// Each value of every state has exactly one tone, and none is repeated.
func TestStateTones(t *testing.T) {
	fields, keys := statusFieldKeys(t)
	for _, k := range keys {
		m := schema.Unwrap(fields[k].Type).Meta()
		if l, ok := schema.Unwrap(fields[k].Type).(schema.ListType); ok {
			m = schema.Unwrap(l.Elem).Meta()
		}
		if m.Kind != "state" {
			continue
		}
		seen := map[string]bool{}
		for _, s := range m.States {
			if seen[s.Value] || s.Value == "" {
				t.Errorf("%s: state value %q is empty or repeated", k, s.Value)
			}
			seen[s.Value] = true
			ok := false
			for _, tone := range schema.Tones {
				ok = ok || tone == s.Tone
			}
			if !ok {
				t.Errorf("%s: state %q has the tone %q, which is not one of the six", k, s.Value, s.Tone)
			}
		}
	}
}

// The status text that came from outside the box is marked untrusted, so a client strips and
// escapes it. Each listed field must be marked; the control is a field the box wrote itself.
func TestUntrustedStatusIsMarked(t *testing.T) {
	fields, _ := statusFieldKeys(t)
	for _, k := range []string{
		"/system/lldp/neighbor system-name", "/system/lldp/neighbor system-description", "/system/lldp/neighbor port-description", "/system/lldp/neighbor chassis-id",
		"/ip/dhcp-server/lease host-name", "/ip/dhcp-server/lease active-client-id", "/ip/dhcp-server/lease user-class", "/ipv6/dhcp-server/lease host-name",
		"/container health-last-output", "/interface/pppoe-client ac-name", "/routing/bgp/session/history shutdown-message", "/ip/dns/blocklist last-error",
		"/log message", "/log fields",
	} {
		f, ok := fields[k]
		if !ok {
			t.Errorf("%s is not a status field", k)
			continue
		}
		if !f.Type.Meta().Untrusted {
			t.Errorf("%s is text from outside the box and is not marked untrusted", k)
		}
	}
	for _, k := range []string{"/interface mtu", "/interface name", "/system/resource kernel"} {
		if fields[k].Type.Meta().Untrusted {
			t.Errorf("%s is the box's own and is marked untrusted", k)
		}
	}
}

// A type says its example, its rule and where a form offers choices from; a secret
// has no example; and the NAT target is its own kind.
func TestTypeDescription(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	m := schema.IfName.Meta()
	if m.Rule == "" || m.Example == "" || m.Suggest == nil || m.Suggest.Path != "/interface" || m.Suggest.Field != "name" {
		t.Errorf("IfName: %+v", m)
	}
	if m := schema.Int(1, 10).Meta(); m.Example != "1" || m.Suggest != nil {
		t.Errorf("an int: %+v", m)
	}
	if m := schema.List(schema.IP, 4).Meta(); m.Example != "2001:db8::1" || m.Elem.Example != "2001:db8::1" {
		t.Errorf("a list: %+v", m)
	}
	if m := schema.NATTarget.Meta(); m.Kind != "nat-target" || m.Example == "" {
		t.Errorf("NAT target: %+v", m)
	}
	// The same on a real object's fields: every field with a type has an example except a secret.
	checked := 0
	for _, p := range reg.Paths() {
		for _, f := range reg.Object(p).Fields {
			tm := f.Type.Meta()
			if f.Secret() {
				if tm.Example != "" {
					t.Errorf("%s %s: a secret has an example", p, f.Name)
				}
				continue
			}
			checked++
			if tm.Example == "" && tm.Kind != "list" && tm.Kind != "or" {
				t.Errorf("%s %s (%s) has no example", p, f.Name, tm.Kind)
			}
		}
	}
	if checked < 1000 {
		t.Errorf("only %d fields checked", checked)
	}
}

// A reason a status field is kept as text says what the value is and why it is not a typed kind. The four stock phrases
// that used to stand in for a reason are refused: they said nothing of the field, and were wrong for some.
func TestTextReasonsSayWhatTheValueIs(t *testing.T) {
	stock := map[string]bool{"message or composite text": true, "composite text": true, "free text from the daemon": true, "free text": true}
	for k, why := range statusText {
		if stock[why] {
			t.Errorf("%s: %q is a stock phrase, not a reason", k, why)
		}
		if len(why) < 12 {
			t.Errorf("%s: the reason %q is too short to say anything", k, why)
		}
	}
	// A time is a time. These were listed as text while they hold an instant.
	for _, k := range []string{"/system/user/api-token last-used", "/system/user/ssh-key last-used", "/system/user/root-key last-used"} {
		if _, listed := statusText[k]; listed {
			t.Errorf("%s holds a time and is still listed as text", k)
		}
	}
}
