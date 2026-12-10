package addon_test

import (
	"bytes"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/recon/addon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testenv"
	"flintwall.org/flintwall/internal/update/sign"
)

const withStatus = `{"name":"rows","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"A test addon",
"processes":[{"name":"main","binary":"bin/x86_64/rows"}],
"objects":[{"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Its tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."}],
 "status":[{"name":"server","type":"string","help":"The server."},{"name":"port","type":"int","help":"The port."}]}]}`

// An addon's own rows show the status it reported, for the fields its manifest declares and no
// others, and nothing while it isn't reporting.
func TestAddonRowStatus(t *testing.T) {
	root := t.TempDir()
	k, _ := sign.Generate()
	m, err := manifest.Parse([]byte(withStatus))
	if err != nil {
		t.Fatal(err)
	}
	data, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(withStatus), Mode: 0o644}, "bin/x86_64/rows": {Data: elf(), Mode: 0o755}}, &k)
	if err != nil {
		t.Fatal(err)
	}
	trust := &pkg.Trust{Keys: []pkg.TrustedKey{{Key: k.Public(), Project: true}}}
	p, err := pkg.Read(bytes.NewReader(data), pkg.Options{Trust: trust})
	if err != nil {
		t.Fatal(err)
	}
	h, err := host.Open(filepath.Join(root, "state"), zfs{root}, host.Datasets{Pkg: "pkg", Data: "data"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h.SetChown(testenv.Lchown)
	pv, _ := h.Install(p, "", "")
	if _, err := h.Install(p, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}
	r := &runner{run: map[string]addon.Want{}, rows: map[string]map[string]any{}}
	sub := addon.New(addon.Options{Host: h, Runner: r})
	if !slices.Contains(sub.StatusPaths(), "/addon/rows/tunnel") {
		t.Fatalf("status paths: %v", sub.StatusPaths())
	}
	objs, _ := m.SchemaObjects()
	reg, err := schema.NewRegistry(objs)
	if err != nil {
		t.Fatal(err)
	}
	id := schema.NewID()
	name, _ := schema.Label.Normalize("t0")
	b := schema.EmptyConfig().Edit()
	b.Put("/addon/rows/tunnel", schema.NewRow(id, "").With("name", name))
	eff := &schema.Effective{Registry: reg, Config: b.Done()}
	row, _ := eff.Row("/addon/rows/tunnel", id)
	if st, err := sub.Status(bg, row); err != nil || len(st) != 0 {
		t.Fatalf("before any report: %v %v", st, err)
	}
	r.rows["rows /addon/rows/tunnel "+id] = map[string]any{"server": "north-2", "port": 40000, "made-up": "x"}
	st, err := sub.Status(bg, row)
	if err != nil || st["server"] != "north-2" || st["port"] != float64(40000) || st["made-up"] != nil {
		t.Fatalf("reported: %v %v", st, err)
	}
	// A value that is not what its field declares is left out, as one never reported; the control
	// is the same fields with values that fit, above.
	r.rows["rows /addon/rows/tunnel "+id] = map[string]any{"server": map[string]any{"nested": "object"}, "port": "forty thousand"}
	st, err = sub.Status(bg, row)
	if err != nil || len(st) != 0 {
		t.Fatalf("values of the wrong type were shown: %v %v", st, err)
	}
	r.rows["rows /addon/rows/tunnel "+id] = map[string]any{"server": "north-3", "port": "forty thousand"}
	if st, _ = sub.Status(bg, row); st["server"] != "north-3" || st["port"] != nil {
		t.Fatalf("one field that fits and one that does not: %v", st)
	}
}
