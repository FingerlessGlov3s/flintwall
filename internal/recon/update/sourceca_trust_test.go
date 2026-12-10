package update

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

// The source's CA is a trusted row, in force. A disabled row, or one that isn't marked trusted,
// gives no CA, and the check refuses to run on it (CAMissing) rather than trust what was switched off.
// The control is the same row enabled and trusted.
func TestSourceCAMustBeAnEnabledTrustedRow(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	const id = "01J0000000000000000000CA01"
	build := func(fields map[string]any) Settings {
		t.Helper()
		b := schema.EmptyConfig().Edit()
		put := func(path, rid string, f map[string]any) {
			row := schema.NewRow(rid, "")
			for k, v := range f {
				val, err := reg.Object(path).Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatalf("%s %s: %v", path, k, err)
				}
				row = row.With(k, val)
			}
			b.Put(path, row)
		}
		put(system.CertPath, id, fields)
		put(system.UpdatePath, schema.SingletonID, map[string]any{"source-ca": id})
		st, ok := settingsOf(&schema.Effective{Registry: reg, Config: b.Done()})
		if !ok {
			t.Fatal("no settings")
		}
		return st
	}
	base := map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	if st := build(with("trusted", true)); st.CAPEM != system.SamplePEM || st.CAMissing != "" {
		t.Fatalf("control: an enabled trusted row gave %q, missing %q", st.CAPEM, st.CAMissing)
	}
	for name, f := range map[string]map[string]any{
		"disabled":    {"name": "ca", "source": "imported", "certificate": system.SamplePEM, "trusted": true, "disabled": true},
		"not trusted": with("trusted", false),
	} {
		if st := build(f); st.CAPEM != "" || st.CAMissing != id {
			t.Errorf("%s: CAPEM %q, missing %q", name, st.CAPEM, st.CAMissing)
		}
	}
}
