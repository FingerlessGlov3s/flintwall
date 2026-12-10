package schema

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"
)

// bigEnum has more values than an error lists, so a wrong value is answered with the nearest one.
func bigEnum() EnumType {
	var vs []string
	for i := 0; i < 41; i++ {
		vs = append(vs, fmt.Sprintf("cap-value-%c%c", 'a'+i%26, 'a'+i/26))
	}
	return Enum(vs...)
}

// nearestByScan is nearestValue as it was: the distance to every choice. The answer must not change.
func nearestByScan(w string, choices []string) string {
	best, bestD := "", 1<<30
	for _, c := range choices {
		if d := editDistance(w, c); d < bestD {
			best, bestD = c, d
		}
	}
	if bestD <= max(2, len(w)/3) {
		return best
	}
	return ""
}

// The nearest value is the same as comparing with every value, for near misses, long inputs and
// everything between.
func TestNearestValueUnchanged(t *testing.T) {
	e := bigEnum()
	r := rand.New(rand.NewSource(7))
	inputs := []string{"", "x", "cap-value-aa", "cap-valu-ab", "cap-value-zz", "CAP-VALUE-AB", strings.Repeat("cap-value-ab", 3)}
	for n := 0; n < 3000; n++ {
		base := e.Values[r.Intn(len(e.Values))]
		b := []byte(base + strings.Repeat("q", r.Intn(30)))
		for i := r.Intn(4); i > 0; i-- {
			b[r.Intn(len(b))] = byte('a' + r.Intn(26))
		}
		inputs = append(inputs, string(b[:r.Intn(len(b)+1)]), string(b))
	}
	for _, in := range inputs {
		if got, want := nearestValue(in, e.Values), nearestByScan(in, e.Values); got != want {
			t.Fatalf("%q: nearest %q, by scanning every value %q", in, got, want)
		}
	}
	// Control: a near miss does have a nearest value, so the comparison above can tell.
	if nearestValue("cap-valu-ab", e.Values) == "" {
		t.Fatal("control: a near miss has no nearest value")
	}
}

// A long wrong value is refused without comparing it with every value: 16 MiB took about 14 s before
// And the bound leaves a slow machine a wide margin.
func TestLongWrongEnumValueIsCheap(t *testing.T) {
	in := strings.Repeat("z", 16<<20)
	start := time.Now()
	if _, err := bigEnum().Normalize(in); err == nil || strings.Contains(err.Error(), "nearest") {
		t.Fatalf("a long wrong value: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("refusing 16 MiB took %v", d)
	}
}

// TestMeasureEnumRefusal times refusing a long wrong value for an enum of 41 values.
// FLINTWALL_MEASURE=1 to run.
func TestMeasureEnumRefusal(t *testing.T) {
	if os.Getenv("FLINTWALL_MEASURE") == "" {
		t.Skip("FLINTWALL_MEASURE=1 to measure")
	}
	e := bigEnum()
	for _, n := range []int{64 << 10, 256 << 10, 1 << 20, 4 << 20} {
		in := strings.Repeat("z", n)
		start := time.Now()
		if _, err := e.Normalize(in); err == nil {
			t.Fatal("taken")
		}
		t.Logf("%d KiB: %v", n>>10, time.Since(start).Round(time.Millisecond))
	}
}
