package commit_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// T-FW-PORTGONE: a commit this box stored at schema 5, with rows that used the either-port match, is upgraded as
// it is read at boot: each becomes a source-port row and a destination-port row, the commit check passes, and N-FW-2
// names each of the two rows, on IPv4 and on IPv6, with a row that never used port as the control that is left
// alone. A version 5 text export that still gives port is refused with the way to write it.
func TestV5StoredConfigWithPortIsSplitAtBootWithTheNotice(t *testing.T) {
	b := v5Box(t)
	b.Engine.Close()
	lg, err := store.OpenLog(b.Dir + "/config/commits")
	if err != nil {
		t.Fatal(err)
	}
	objs := map[string]any{"/firewall/zone": []any{
		map[string]any{"id": v5zLAN, "fields": map[string]any{"name": "LAN"}},
		map[string]any{"id": v5zWAN, "fields": map[string]any{"name": "WAN"}},
	}}
	rules := []any{
		map[string]any{"id": v5r1, "pos": "a", "fields": map[string]any{"name": "dns4", "from": v5zLAN, "to": v5zWAN, "family": "ipv4", "src-address": []any{"192.0.2.0/24"}, "protocol": []any{"udp"}, "port": []any{"5353"}}},
		map[string]any{"id": v5r2, "pos": "b", "fields": map[string]any{"name": "dns6", "from": v5zLAN, "to": v5zWAN, "family": "ipv6", "src-address": []any{"2001:db8::/32"}, "protocol": []any{"udp"}, "port": []any{"5353"}, "disabled": true}},
		map[string]any{"id": v5r4, "pos": "c", "fields": map[string]any{"name": "web", "from": v5zLAN, "to": v5zWAN, "protocol": []any{"tcp"}, "dst-port": []any{"443"}}},
	}
	objs["/firewall/rule"] = rules
	snap, _ := json.Marshal(map[string]any{"schema-version": 5, "objects": objs})
	head := lg.Head()
	if err := lg.Append(&store.Record{Rev: head + 1, Parent: head, Time: b.Clock.Now(), Author: "root", Source: store.SourceMigration, Message: "stored at schema 5", Diff: json.RawMessage(`[]`), Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	if err := lg.SetOutcome(store.Outcome{Rev: head + 1, Status: store.Applied, Time: b.Clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.TryStart(); err != nil {
		t.Fatal(err)
	}
	a := b.Session("root")
	c := b.Candidate(a)
	b.Add(a, c, "/firewall/zone", testbox.F{"name": "OTHER"})
	rep, err := b.Engine.Commit(context.Background(), commit.Request{Actor: a, Candidate: c, Message: "check", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	view, err := b.Engine.View(a, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Problems {
		if p.Severity == schema.SevError {
			t.Errorf("refused: %s %s %s: %s", p.Code, p.Path, p.Field, p.Message)
		}
	}
	type seen struct {
		src, dst, disabled []string
		family             string
	}
	got := map[string]seen{}
	nameOf := map[string]string{}
	var order []string
	for _, r := range view.Rows("/firewall/rule") {
		n := r.Get("name").Str()
		nameOf[r.ID] = n
		order = append(order, n)
		if !r.Get("port").IsZero() {
			t.Errorf("%s still has port", n)
		}
	}
	for _, r := range view.Rows("/firewall/rule") {
		n := r.Get("name").Str()
		var src, dst []string
		for _, it := range r.Get("src-port").Items() {
			src = append(src, it.Str())
		}
		for _, it := range r.Get("dst-port").Items() {
			dst = append(dst, it.Str())
		}
		got[n] = seen{src: src, dst: dst, family: r.Get("family").Str(), disabled: []string{map[bool]string{true: "yes", false: "no"}[r.Get("disabled").Bool()]}}
	}
	if want := "dns4-src,dns4-dst,dns6-src,dns6-dst,web"; strings.Join(order, ",") != want {
		t.Fatalf("rows in order %v, want %s", order, want)
	}
	check := func(name string, src, dst []string, family, disabled string) {
		t.Helper()
		g := got[name]
		if strings.Join(g.src, ",") != strings.Join(src, ",") || strings.Join(g.dst, ",") != strings.Join(dst, ",") || g.family != family || g.disabled[0] != disabled {
			t.Errorf("%s: src %v dst %v family %q disabled %v; want src %v dst %v family %q disabled %s", name, g.src, g.dst, g.family, g.disabled, src, dst, family, disabled)
		}
	}
	check("dns4-src", []string{"5353"}, nil, "ipv4", "no")
	check("dns4-dst", nil, []string{"5353"}, "ipv4", "no")
	check("dns6-src", []string{"5353"}, nil, "ipv6", "yes")
	check("dns6-dst", nil, []string{"5353"}, "ipv6", "yes")
	check("web", nil, []string{"443"}, "", "no")
	fired := map[string]int{}
	for _, p := range rep.Problems {
		if p.Code == "N-FW-2" {
			fired[nameOf[p.ID]]++
		}
	}
	for _, n := range []string{"dns4-src", "dns4-dst", "dns6-src", "dns6-dst"} {
		if fired[n] != 1 {
			t.Errorf("N-FW-2 fired %d times for %s, want once (%v)", fired[n], n, fired)
		}
	}
	if len(fired) != 4 {
		t.Errorf("N-FW-2 named %v, want the four rows made and not web", fired)
	}
}

func TestV5TextExportWithPortIsRefusedAndWithoutItImports(t *testing.T) {
	const head = "# Flintwall config, schema version 5, box flintwall, revision 1 (running), 2026-12-04T09:30:00Z\n/firewall/zone add name=LAN\n/firewall/zone add name=WAN\n"
	for _, c := range []struct {
		name, row string
		ok        bool
	}{
		{"IPv4 with port", "/firewall/rule add name=a from=LAN to=WAN family=ipv4 protocol=udp port=5353\n", false},
		{"IPv6 with port", "/firewall/rule add name=a from=LAN to=WAN family=ipv6 protocol=udp port=5353\n", false},
		{"control: IPv6 with dst-port", "/firewall/rule add name=a from=LAN to=WAN family=ipv6 protocol=udp dst-port=5353\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := v5Box(t)
			a := b.Session("root")
			cand := b.Candidate(a)
			_, err := b.Engine.ImportText(a, cand, head+c.row, commit.TextImportOptions{Merge: true})
			if c.ok != (err == nil) {
				t.Fatalf("import error %v, want ok=%v", err, c.ok)
			}
			if !c.ok && !strings.Contains(err.Error(), "src-port") {
				t.Errorf("the refusal does not say how to write it: %v", err)
			}
		})
	}
}
