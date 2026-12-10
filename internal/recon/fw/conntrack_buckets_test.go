package fw

import (
	"os"
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A-772: buckets is wanted as the kernel keeps it, a whole number of pages of bucket heads, so what
// the kernel reads back isn't drift and isn't written again. The control is a size that's already
// whole pages, which is wanted as it is, and the plan for a kernel already at the rounded size,
// which is empty.
func TestBucketsAreWhatTheKernelKeeps(t *testing.T) {
	per := int64(os.Getpagesize() / 8)
	for _, c := range []struct{ set, want int64 }{
		{1000000, (1000000 + per - 1) / per * per},
		{262144, 262144},
		{1024, 1024},
		{1025, 1024 + per},
	} {
		if got := kernelBuckets(c.set); got != c.want {
			t.Errorf("buckets=%d: wanted as %d, the kernel keeps %d", c.set, got, c.want)
		}
	}
	if per == 512 && kernelBuckets(1000000) != 1000448 {
		t.Errorf("1,000,000 on 4 KiB pages is 1,000,448, not %d", kernelBuckets(1000000))
	}
	s := &Conntrack{}
	// What a config with buckets=1000000 wants
	b := schema.EmptyConfig().Edit()
	val, err := fwschema.Conntrack.Field("buckets").Type.Normalize(1000000)
	if err != nil {
		t.Fatal(err)
	}
	b.Put(fwschema.CTPath, schema.NewRow(schema.SingletonID, "").With("buckets", val))
	d, err := s.Desired(&schema.Effective{Config: b.Done()})
	if err != nil {
		t.Fatal(err)
	}
	want := strconv.FormatInt(kernelBuckets(1000000), 10)
	if got := d.(CTDesired)["nf_conntrack_buckets"]; got != want {
		t.Errorf("buckets=1000000 is wanted as %q, the kernel keeps %s", got, want)
	}
	if ops := s.Plan(CTDesired{"nf_conntrack_buckets": want}, CTActual{"nf_conntrack_buckets": want}); len(ops) != 0 {
		t.Errorf("a kernel at the rounded size is planned again: %v", ops)
	}
	if ops := s.Plan(CTDesired{"nf_conntrack_buckets": want}, CTActual{"nf_conntrack_buckets": "262144"}); len(ops) != 1 {
		t.Errorf("a kernel at another size isn't planned: %v", ops)
	}
}
