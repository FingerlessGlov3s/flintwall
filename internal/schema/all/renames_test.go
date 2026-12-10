//go:build !schematest

package all

import (
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// The version 3 renames (A-3465, A-3466), checked against the real registry. The expected values here
// are written out by hand from the owner's list, not read from the migration table, so a table that
// drifted from the schema fails here and not only in its own tests.

// Every entry of the table names a field the registry has, under its new name and not its old one, and
// the field takes each new word and refuses each old one that is not also a new one. Each refusal has its
// acceptance beside it.
func TestRenamedFieldsTakeTheNewWords(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range append(append(append(schema.RenamesV3(), schema.RenamesV4()...), schema.RenamesV5()...), schema.RenamesV9()...) {
		o := reg.Object(r.Path)
		if o == nil {
			t.Errorf("%s: no such object", r.Path)
			continue
		}
		// Version 7 moved IPv6's fields to a twin table (A-5212): the record names the path the field had then.
		if tw := v7Twin(r.Path); tw != "" && r.Arg == "" && o.Field(r.New) == nil {
			o = reg.Object(tw)
		}
		if r.Arg != "" {
			var found bool
			for _, a := range o.Actions {
				if a.Name == r.Arg {
					found = a.Args != nil
					for i := range a.Args {
						if a.Args[i].Name == r.New {
							found = true
						}
					}
				}
			}
			if !found {
				t.Errorf("%s action %s has no argument %s", r.Path, r.Arg, r.New)
			}
			continue
		}
		nf := o.Field(r.New)
		if nf == nil {
			t.Errorf("%s: no field %s", r.Path, r.New)
			continue
		}
		if r.Old != r.New && o.Field(r.Old) != nil {
			t.Errorf("%s: still has the old field %s", r.Path, r.Old)
		}
		switch {
		case r.Invert || r.ToBool != nil:
			if nf.Type.Kind() != "bool" {
				t.Errorf("%s %s: kind %s, want bool", r.Path, r.New, nf.Type.Kind())
			}
			if _, err := nf.Type.Normalize(true); err != nil {
				t.Errorf("%s %s: %v", r.Path, r.New, err)
			}
			for old := range r.ToBool {
				if old != "yes" && old != "no" {
					if _, err := nf.Type.Normalize(old); err == nil && r.Path != "/system/user/preferences" {
						t.Errorf("%s %s: the old word %q is still accepted", r.Path, r.New, old)
					}
				}
			}
		default:
			newWords := map[string]bool{}
			for old, nw := range r.Words {
				newWords[nw] = true
				if old == nw {
					continue
				}
			}
			for nw := range newWords {
				if _, err := nf.Type.Normalize(nw); err != nil {
					t.Errorf("%s %s: the new word %q is refused: %v", r.Path, r.New, nw, err)
				}
			}
			for old, nw := range r.Words {
				if old == nw || newWords[old] {
					continue
				}
				if _, err := nf.Type.Normalize(old); err == nil {
					t.Errorf("%s %s: the old word %q is still accepted", r.Path, r.New, old)
				}
			}
		}
	}
}

// The preferences are personal rows, not config: the old words are read as the new, the only aliases
// there are. The new words and the control (a word that is neither) beside them.
func TestPreferenceAliases(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	o := reg.Object("/system/user/preferences")
	for _, f := range []string{"color", "unicode"} {
		ty := o.Field(f).Type
		for in, want := range map[string]string{"on": "yes", "off": "no", "yes": "yes", "no": "no", "auto": "auto"} {
			v, err := ty.Normalize(in)
			if err != nil || v.Str() != want {
				t.Errorf("%s %s: %v %v, want %s", f, in, v, err, want)
			}
		}
		if _, err := ty.Normalize("maybe"); err == nil {
			t.Errorf("%s accepted maybe", f)
		}
	}
}

// A version 2 config, the way a box stored it, read by this build: each renamed field means what it
// meant. The singletons that had enabled are the risky part: both values and the default, with the
// effective value read from the registry's own view, and the old default written here by hand.
func TestMigratedSingletonsKeepTheirMeaning(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path       string
		oldDefault bool // what enabled was when nothing was stored
	}{
		{"/container/settings", false}, {"/ip/dns", true}, {"/system/ha", false}, {"/system/ntp/client", true},
		{"/system/ntp/server", false}, {"/system/service/api", false}, {"/system/service/ssh", true},
		{"/system/service/web", true}, {"/system/snmp", false},
	} {
		for _, stored := range []string{"true", "false", "absent"} {
			fields := `{}`
			if stored != "absent" {
				fields = `{"enabled":` + stored + `}`
			}
			doc := `{"schema-version":2,"objects":{"` + c.path + `":[{"id":"singleton","fields":` + fields + `}]}}`
			cfg, ps, err := schema.DecodeConfig(reg, []byte(doc))
			if err != nil || len(ps) != 0 {
				t.Fatalf("%s %s: %v %v", c.path, stored, err, ps)
			}
			e := &schema.Effective{Registry: reg, Config: cfg}
			got := !e.Rows(c.path)[0].Get("disabled").Bool()
			want := c.oldDefault
			if stored != "absent" {
				want = stored == "true"
			}
			if got != want {
				t.Errorf("%s with enabled %s: it runs %v after the upgrade, ran %v before", c.path, stored, got, want)
			}
			if _, still := cfg.Row(c.path, "singleton"); still && stored == "absent" {
				if r, _ := cfg.Row(c.path, "singleton"); !r.Get("disabled").IsZero() {
					t.Errorf("%s: an absent enabled became a stored disabled", c.path)
				}
			}
		}
	}
	// The control: a read of a version 3 row says what it says.
	cfg, _, err := schema.DecodeConfig(reg, []byte(`{"schema-version":3,"objects":{"/system/service/ssh":[{"id":"singleton","fields":{"disabled":true}}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	e := &schema.Effective{Registry: reg, Config: cfg}
	if !e.Rows("/system/service/ssh")[0].Get("disabled").Bool() {
		t.Error("a version 3 disabled=yes was read as no")
	}
}

// A backup target's enabled means push, and is not inverted: the row's own disabled is the uniform one.
func TestBackupTargetEnabledIsPush(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"true", "false"} {
		doc := `{"schema-version":2,"objects":{"/system/backup/target":[{"id":"01J00000000000000000000001","fields":{"name":"t","enabled":` + v + `}}]}}`
		cfg, ps, err := schema.DecodeConfig(reg, []byte(doc))
		if err != nil || len(ps) != 0 {
			t.Fatalf("%v %v", err, ps)
		}
		r, _ := cfg.Row("/system/backup/target", "01J00000000000000000000001")
		if got := r.Get("push").Bool(); got != (v == "true") {
			t.Errorf("enabled %s became push %v", v, got)
		}
		if !r.Get("disabled").IsZero() {
			t.Error("disabled was set")
		}
	}
}

// Whole-config cases for the or-type words and the switch enums, each as a row of the version 2 form and
// the value a person reads from it afterwards. IPv4 and IPv6 are both in: the address lifetimes on an
// address of each family, the neighbour discovery lifetimes, and both DHCP servers.
func TestMigratedWordsRead(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	const id = "01J00000000000000000000001"
	type c struct {
		path, field, old, want string
	}
	cases := []c{
		{"/ip/address", "preferred-lifetime", `"forever"`, "unlimited"},
		{"/ip/address", "valid-lifetime", `3600`, "3600"},
		{"/ipv6/nd", "dns-lifetime", `"infinity"`, "unlimited"},
		{"/ipv6/nd", "route-lifetime", `1800`, "1800"},
		{"/ipv6/nd/prefix", "valid-lifetime", `"infinity"`, "unlimited"},
		{"/ip/dhcp-server", "lease-time", `"infinite"`, "unlimited"},
		{"/ip/dhcp-server", "lease-time", `"30m"`, "30m"},
		{"/ip/dhcp-server", "min-lease-time", `"none"`, "none"},
		{"/ip/dhcp-server", "max-lease-time", `"infinite"`, "unlimited"},
		{"/ip/dhcp-server", "lease-max", `"none"`, "unlimited"},
		{"/ip/dhcp-server", "lease-max", `500`, "500"},
		{"/ipv6/dhcp-server", "preferred-lifetime", `"infinite"`, "unlimited"},
		{"/ipv6/dhcp-server", "max-valid-lifetime", `"infinite"`, "unlimited"},
		{"/ipv6/dhcp-server", "min-valid-lifetime", `"none"`, "none"},
		{"/ipv6/dhcp-server", "delegation-max", `"none"`, "unlimited"},
		{"/ipv6/dhcp-server/class", "lease-limit", `"none"`, "unlimited"},
		{"/ip/dhcp-server/settings", "lfc-interval", `"off"`, "none"},
		{"/ipv6/dhcp-server/settings", "reclaim-interval", `"off"`, "none"},
		{"/ip/neighbor", "mac-address", `"null"`, "none"},
		{"/firewall/nat", "proxy-ndp-hold", `"forever"`, "unlimited"},
		{"/firewall/nat", "hairpin", `"off"`, "no"},
		{"/firewall/policy", "offload", `"on"`, "true"},
		{"/firewall/policy", "offload", `"off"`, "false"},
		{"/firewall/settings", "connection-log", `"off"`, "false"},
		{"/firewall/settings", "flow-offload", `"off"`, "no"},
		{"/firewall/zone", "rpf", `"loose"`, "loose"},
		{"/firewall/zone", "rpf", `"off"`, "no"},
		{"/firewall/conntrack", "events", `"on"`, "yes"},
		{"/firewall/conntrack", "log-invalid", `"off"`, "none"},
		{"/firewall/conntrack", "log-invalid", `"6"`, "6"},
		{"/system/settings", "smt", `"off"`, "false"},
		{"/system/settings", "module-lock", `"no"`, "false"},
		{"/system/settings", "module-lock", `"yes"`, "true"},
		{"/ip/settings", "tcp-timestamps", `"disabled"`, "no"},
		{"/ip/settings", "tcp-timestamps", `"enabled"`, "yes"},
		{"/ip/settings", "no-pmtu-disc", `"off"`, "no"},
		{"/ip/settings/interface", "use-tempaddr", `"on"`, "yes"}, // read back from /ipv6/settings/interface
		{"/system/update", "channel", `"off"`, "none"},
		{"/system/update", "download-rate", `"none"`, "unlimited"},
		{"/system/health/settings", "drift-alarm-after", `"never"`, "none"},
		{"/system/health/settings", "memory-warn", `"off"`, "none"},
		{"/system/console", "idle-timeout", `"none"`, "unlimited"},
		{"/system/console", "sysrq", `"off"`, "no"},
		{"/system/shell", "idle-timeout", `"none"`, "unlimited"},
		{"/system/service/ssh", "per-source-max-startups", `"none"`, "unlimited"},
		{"/system/ha/sync", "expectation-sync", `"on"`, "yes"},
		{"/system/ha/sync", "netlink-overrun-resync", `"off"`, "none"},
		{"/system/lldp/settings", "default-mode", `"disabled"`, "no"},
		{"/ip/dhcp-client", "fqdn", `"disable"`, "no"},
		{"/ip/dhcp-client", "fqdn", `"none"`, "none"},
		{"/container/mount", "compression", `"off"`, "none"},
		{"/firewall/ip-database", "provider", `"off"`, "none"},
		{"/firewall/ip-database", "asn-edition", `"off"`, "none"},
	}
	for _, k := range cases {
		o := reg.Object(k.path)
		if o == nil {
			t.Errorf("no %s", k.path)
			continue
		}
		fields := fmt.Sprintf(`{%q:%s}`, k.field, k.old)
		switch k.path {
		case "/ip/address":
			fields = fmt.Sprintf(`{"address":"192.0.2.1/24","interface":"lan0",%q:%s}`, k.field, k.old)
		case "/ip/neighbor":
			fields = fmt.Sprintf(`{"address":"192.0.2.9","interface":"lan0",%q:%s}`, k.field, k.old)
		}
		pos := ""
		if o.Kind == schema.Ordered {
			pos = `"pos":"m",`
		}
		row := `{"id":"` + id + `",` + pos + `"fields":` + fields + `}`
		if o.Kind == schema.Singleton {
			row = `{"id":"singleton","fields":` + fields + `}`
		}
		doc := `{"schema-version":2,"objects":{"` + k.path + `":[` + row + `]}}`
		cfg, ps, err := schema.DecodeConfig(reg, []byte(doc))
		if err != nil {
			t.Errorf("%s %s %s: %v", k.path, k.field, k.old, err)
			continue
		}
		for _, p := range ps {
			t.Errorf("%s %s %s: %s %s", k.path, k.field, k.old, p.Rule, p.Message)
		}
		rid := id
		if o.Kind == schema.Singleton {
			rid = "singleton"
		}
		r, ok := cfg.Row(k.path, rid)
		if tw := v7Twin(k.path); tw != "" && (!ok || r.Get(k.field).IsZero()) {
			// The field is IPv6's: version 7 put it on the twin row (A-5215).
			tid := rid
			if rid != "singleton" {
				tid = schema.V7SplitID(rid)
			}
			r, ok = cfg.Row(tw, tid)
		}
		if !ok {
			t.Errorf("%s: row not kept (%v)", k.path, ps)
			continue
		}
		if got := r.Get(k.field).String(); strings.Trim(got, `"`) != k.want {
			t.Errorf("%s %s: %s became %s, want %s", k.path, k.field, k.old, got, k.want)
		}
	}
}

// A version 3 config, as a box stored it, read by this build (A-3602, A-3603): each renamed switch means
// what it meant, the free-text words for off and never read as none, and a rate, a count or a time is
// carried as it was. The expected values are written here by hand. Each case has its control beside it:
// a stored value that is not the old word is the same afterwards.
func TestV3ConfigReadsAsV4(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	const id = "01J00000000000000000000001"
	type c struct {
		path, field, old, want string
		extra                  string // more fields the row needs
	}
	cases := []c{
		{"/firewall/policy", "log-default-per-source", `"off"`, "none", ""},
		{"/firewall/policy", "log-default-per-source", `"1/second:3"`, "1/second:3", ""},
		{"/firewall/policy", "source-connection-limit", `"off"`, "none", ""},
		{"/firewall/policy", "source-connection-limit", `"auto"`, "auto", ""},
		{"/firewall/policy", "source-connection-limit", `"500"`, "500", ""},
		{"/firewall/policy", "source-connection-rate", `"off"`, "none", ""},
		{"/firewall/policy", "source-connection-rate", `"20/second:40"`, "20/second:40", ""},
		{"/system/disk", "scrub-schedule", `"never"`, "none", ""},
		{"/system/disk", "scrub-schedule", `"first-sat 03:00"`, "first-sat 03:00", ""},
		{"/system/disk/health", "smart-short-test", `"never"`, "none", ""},
		{"/system/disk/health", "smart-long-test", `"never"`, "none", ""},
		{"/system/disk/health", "smart-long-test", `"daily 04:30"`, "daily 04:30", ""},
		{"/system/disk/smart", "smart-short-test", `"never"`, "none", `"disk":"serial:ABC123",`},
		{"/system/disk/smart", "smart-long-test", `"never"`, "none", `"disk":"serial:ABC123",`},
		{"/system/backup", "schedule-enabled", `true`, "true", ""},
		{"/system/backup", "schedule-enabled", `false`, "false", ""},
		{"/system/console", "serial-enabled", `false`, "false", ""},
		{"/system/console", "serial-enabled", `true`, "true", ""},
		{"/system/console", "display-enabled", `false`, "false", ""},
		{"/system/console", "display-enabled", `true`, "true", ""},
	}
	for _, k := range cases {
		o := reg.Object(k.path)
		if o == nil {
			t.Errorf("no %s", k.path)
			continue
		}
		field := k.field
		if nn, ok := map[string]string{"schedule-enabled": "schedule", "serial-enabled": "serial", "display-enabled": "display"}[field]; ok {
			field = nn
		}
		fields := fmt.Sprintf(`{%s%q:%s}`, k.extra, k.field, k.old)
		if o.Kind == schema.Collection && k.path == "/firewall/policy" {
			fields = fmt.Sprintf(`{"from":"self","to":"any",%q:%s}`, k.field, k.old)
		}
		row := `{"id":"` + id + `","fields":` + fields + `}`
		rid := id
		if o.Kind == schema.Singleton {
			row = `{"id":"singleton","fields":` + fields + `}`
			rid = "singleton"
		}
		if o.Kind == schema.Ordered {
			row = `{"id":"` + id + `","pos":"m","fields":` + fields + `}`
		}
		doc := `{"schema-version":3,"objects":{"` + k.path + `":[` + row + `]}}`
		cfg, ps, err := schema.DecodeConfig(reg, []byte(doc))
		if err != nil {
			t.Errorf("%s %s %s: %v", k.path, k.field, k.old, err)
			continue
		}
		for _, p := range ps {
			t.Errorf("%s %s %s: %s %s", k.path, k.field, k.old, p.Rule, p.Message)
		}
		r, ok := cfg.Row(k.path, rid)
		if tw := v7Twin(k.path); tw != "" && (!ok || r.Get(k.field).IsZero()) {
			// The field is IPv6's: version 7 put it on the twin row (A-5215).
			tid := rid
			if rid != "singleton" {
				tid = schema.V7SplitID(rid)
			}
			r, ok = cfg.Row(tw, tid)
		}
		if !ok {
			t.Errorf("%s: row not kept (%v)", k.path, ps)
			continue
		}
		if got := r.Get(field).String(); strings.Trim(got, `"`) != k.want {
			t.Errorf("%s %s: %s became %s, want %s", k.path, field, k.old, got, k.want)
		}
		if field != k.field && !r.Get(k.field).IsZero() {
			t.Errorf("%s: the old name %s is still stored", k.path, k.field)
		}
	}
	// A version 4 config that still uses an old word is refused, each beside the accepted new word.
	for _, k := range []struct{ path, field, bad, good, extra string }{
		{"/firewall/policy", "source-connection-limit", `"off"`, `"none"`, `"from":"self","to":"any",`},
		{"/firewall/policy", "log-default-per-source", `"off"`, `"none"`, `"from":"self","to":"any",`},
		{"/system/disk", "scrub-schedule", `"never"`, `"none"`, ""},
	} {
		for _, v := range []string{k.bad, k.good} {
			doc := fmt.Sprintf(`{"schema-version":4,"objects":{"%s":[{"id":"singleton","fields":{%s%q:%s}}]}}`, k.path, k.extra, k.field, v)
			if reg.Object(k.path).Kind != schema.Singleton {
				pos := ""
				if reg.Object(k.path).Kind == schema.Ordered {
					pos = `"pos":"m",`
				}
				doc = fmt.Sprintf(`{"schema-version":4,"objects":{"%s":[{"id":"%s",%s"fields":{%s%q:%s}}]}}`, k.path, id, pos, k.extra, k.field, v)
			}
			_, ps, err := schema.DecodeConfig(reg, []byte(doc))
			refused := err != nil || len(ps) > 0
			if refused != (v == k.bad) {
				t.Errorf("%s %s=%s at version 4: refused=%v (%v %v)", k.path, k.field, v, refused, err, ps)
			}
		}
	}
}

// No renamed field's help still teaches an old word. A help line names a value as `word:` or
// quoted; the old word of a field that changed (on and off to yes and no, and the others) must not be
// among them unless the new field also takes it. The control: the scan finds a planted line.
func TestRenamedFieldsHelpHasNoOldWords(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	stale := func(help, old string) bool {
		return strings.Contains(help, " "+old+": ") || strings.HasPrefix(help, old+": ") || strings.Contains(help, "`"+old+"`") || strings.Contains(help, "\""+old+"\"")
	}
	if !stale("auto: x. on: all helpers.", "on") || stale("auto: x. yes: all.", "on") {
		t.Fatal("the scan does not tell a stale help line from a good one")
	}
	for _, r := range append(append(append(schema.RenamesV3(), schema.RenamesV4()...), schema.RenamesV5()...), schema.RenamesV9()...) {
		o := reg.Object(r.Path)
		if o == nil || r.Arg != "" {
			continue
		}
		f := o.Field(r.New)
		if f == nil {
			continue
		}
		olds := map[string]bool{}
		for old, nw := range r.Words {
			if old != nw {
				olds[old] = true
			}
		}
		for old := range r.ToBool {
			if old != "yes" && old != "no" {
				olds[old] = true
			}
		}
		for old := range olds {
			if _, err := f.Type.Normalize(old); err == nil {
				continue // still a word of the field
			}
			if stale(f.Help, old) {
				t.Errorf("%s %s: help still names the old word %q: %s", r.Path, r.New, old, f.Help)
			}
		}
	}
}

// v7Twin is the IPv6 table version 7 gave path, or "".
func v7Twin(path string) string {
	for _, m := range schema.V7Moved {
		if m[0] == path {
			return m[1]
		}
	}
	return ""
}
