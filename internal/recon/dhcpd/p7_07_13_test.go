package dhcpd

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// Static leases exported in an import format come back as they were, whatever the
// free text holds: quotes, apostrophes, backslashes, spaces, commas and semicolons, in each format,
// both families. A lease known only by its circuit id exports with that id. The plain value is the
// control: it round-trips too.
func TestStaticLeaseExportImportRoundTrip(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	comments := []string{`plain`, `the "big" printer`, `bob's`, `it's "mine"`, `a\b`, `x, y; z`, `trailing\`, `two  spaces`}
	for _, family := range []int{4, 6} {
		for _, format := range []string{"csv", "cli"} {
			for i, comment := range comments {
				t.Run(fmt.Sprintf("v%d/%s/%d", family, format, i), func(t *testing.T) {
					cb := schema.EmptyConfig().Edit()
					put := func(path string, f map[string]any) {
						r := schema.NewRow(schema.NewID(), "")
						for k, v := range f {
							val, err := reg.Object(path).Field(k).Type.Normalize(v)
							if err != nil {
								t.Fatalf("%s %s: %v", path, k, err)
							}
							r = r.With(k, val)
						}
						cb.Put(path, r)
					}
					path, srvPath := dhcpsrv.LeasePath, dhcpsrv.ServerPath
					lease := map[string]any{"server": "lan", "address": "192.0.2.10", "mac-address": "02:00:00:00:00:01", "comment": comment, "host-name": "host1"}
					if family == 6 {
						path, srvPath = dhcpsrv.Lease6Path, dhcpsrv.Server6Path
						lease = map[string]any{"server": "lan", "address": "::10", "duid": "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:01", "comment": comment, "host-name": "host1"}
					}
					put(srvPath, map[string]any{"name": "lan", "interface": "lan0"})
					put(path, lease)
					if family == 4 {
						put(path, map[string]any{"server": "lan", "address": "192.0.2.11", "agent-circuit-id": "eth1"})
					}
					e := &schema.Effective{Registry: reg, Config: cb.Done()}
					out, err := Export(e, family, format, "")
					if err != nil {
						t.Fatal(err)
					}
					text, _ := out["data"].(string)
					if text == "" {
						t.Fatalf("export: %v", out)
					}
					rows, errs := ParseImport(family, format, "lan", text)
					if len(errs) > 0 {
						t.Fatalf("import errors %v for\n%s", errs, text)
					}
					want := 1
					if family == 4 {
						want = 2
					}
					if len(rows) != want {
						t.Fatalf("%d rows for\n%s", len(rows), text)
					}
					if got := rows[0]["comment"]; got != comment {
						t.Errorf("comment came back as %q, was %q, in\n%s", got, comment, text)
					}
					if rows[0]["host-name"] != "host1" {
						t.Errorf("host-name %v", rows[0]["host-name"])
					}
					if family == 4 && rows[1]["agent-circuit-id"] != "eth1" {
						t.Errorf("the circuit id was not exported: %v\n%s", rows[1], text)
					}
				})
			}
		}
	}
}
