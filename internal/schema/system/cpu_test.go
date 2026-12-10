package system_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// IPv6 does not apply to /system/cpu: nothing here touches the network.

// The frequency forms the catalogue gives (800MHz, 1.2GHz) read as the kilohertz the kernel's files
// hold. The expected numbers are worked out by hand from the units, not from the code.
func TestCPUFrequencyForms(t *testing.T) {
	for _, c := range []struct {
		in   string
		khz  int64
		back string
	}{
		{"800MHz", 800000, "800MHz"},
		{"1.2GHz", 1200000, "1.2GHz"},
		{"2.4ghz", 2400000, "2.4GHz"},
		{"1200MHz", 1200000, "1.2GHz"},
		{"2GHz", 2000000, "2GHz"},
		{"1200000kHz", 1200000, "1.2GHz"},
		{"1234567kHz", 1234567, "1234567kHz"},
		{"1.5GHz", 1500000, "1.5GHz"},
		{"400MHz", 400000, "400MHz"},
	} {
		khz, err := system.ParseFrequency(c.in)
		if err != nil || khz != c.khz {
			t.Errorf("%s: %d, %v; want %d", c.in, khz, err, c.khz)
		}
		if got := system.FormatFrequency(c.khz); got != c.back {
			t.Errorf("%d kHz written as %s, want %s", c.khz, got, c.back)
		}
	}
	for _, bad := range []string{"", "fast", "800", "0MHz", "-1GHz", "1.2", "1.0000005GHz", "MHz", "1,2GHz"} {
		if khz, err := system.ParseFrequency(bad); err == nil {
			t.Errorf("%q was read as %d kHz", bad, khz)
		}
	}
}

func cpuProblems(t *testing.T, fields map[string]string) []schema.Problem {
	t.Helper()
	reg, err := schema.NewRegistry([]*schema.Object{&system.CPU})
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	r := schema.NewRow(schema.SingletonID, "")
	for k, v := range fields {
		val, err := reg.Object(system.CPUPath).Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%s: %v", k, v, err)
		}
		r = r.With(k, val)
	}
	b.Put(system.CPUPath, r)
	return schema.ValidateRows(reg, b.Done())
}

func hasCode(ps []schema.Problem, code string) *schema.Problem {
	for i := range ps {
		if ps[i].Code == code {
			return &ps[i]
		}
	}
	return nil
}

// E-CPU-2 and W-CPU-2 (T-LINT-1, T-LINT-2): each fires on its case and not on its near-miss.
func TestCPUSchemaRules(t *testing.T) {
	// E-CPU-2: a minimum above the maximum, with the exact text. The near-misses are equal limits (a pin)
	// and a minimum under the maximum, written in different units so a text comparison would be wrong.
	p := hasCode(cpuProblems(t, map[string]string{"min-frequency": "2GHz", "max-frequency": "1200MHz"}), "E-CPU-2")
	if p == nil || p.Severity != schema.SevError || p.Message != "min-frequency 2GHz is above max-frequency 1.2GHz; lower the minimum or raise the maximum" {
		t.Errorf("min above max: %+v", p)
	}
	for _, f := range []map[string]string{
		{"min-frequency": "1.2GHz", "max-frequency": "1200MHz"},
		{"min-frequency": "800MHz", "max-frequency": "1.2GHz"},
		{"min-frequency": "2GHz"},
		{"max-frequency": "800MHz"},
	} {
		if hasCode(cpuProblems(t, f), "E-CPU-2") != nil {
			t.Errorf("%v: E-CPU-2 fired", f)
		}
	}
	// W-CPU-2: performance with a minimum. Near-misses: powersave with a minimum, performance with only a
	// maximum, performance alone.
	p = hasCode(cpuProblems(t, map[string]string{"governor": "performance", "min-frequency": "800MHz"}), "W-CPU-2")
	if p == nil || p.Severity != schema.SevWarning || p.Message != "min-frequency is ignored under the performance governor" {
		t.Errorf("performance with a minimum: %+v", p)
	}
	for _, f := range []map[string]string{
		{"governor": "powersave", "min-frequency": "800MHz"},
		{"governor": "performance", "max-frequency": "2GHz"},
		{"governor": "performance"},
		{"min-frequency": "800MHz"},
	} {
		if hasCode(cpuProblems(t, f), "W-CPU-2") != nil {
			t.Errorf("%v: W-CPU-2 fired", f)
		}
	}
	// A value that is not a frequency is refused when the row is set.
	reg, _ := schema.NewRegistry([]*schema.Object{&system.CPU})
	if _, err := reg.Object(system.CPUPath).Field("max-frequency").Type.Normalize("fast"); err == nil {
		t.Error("max-frequency=fast was taken")
	}
}
