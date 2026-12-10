package fw

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// FW_MEASURE=1, as root in a network namespace of its own (unshare -n): the zone matrix over the reference
// topology's firewall with the real nft, its table loaded, timed. The lab's before-and-after figures are this.
func TestMeasureMatrixRealNft(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" || os.Geteuid() != 0 {
		t.Skip("a measurement; FW_MEASURE=1, as root, under unshare -n")
	}
	f, _, _ := matrixRig(t, 0, "")
	f.fakeNft = nil
	f.o.Nft = "nft"
	d := f.Running()
	ctx := context.Background()
	if _, err := f.run(ctx, "add table inet flintwall\ndelete table inet flintwall\n"+d.Text, "-f", "-"); err != nil {
		t.Fatalf("loading the table: %v", err)
	}
	// Some entries in a limit's sets, IPv4 and IPv6, so the counts read are not all 0.
	for _, s := range d.Out.Sets {
		switch {
		case strings.HasPrefix(s.Name, "pcl_") && strings.HasSuffix(s.Name, "_v4"):
			_, _ = f.run(ctx, "", "add", "element", "inet", "flintwall", s.Name, "{ 198.51.100.7 }")
		case strings.HasPrefix(s.Name, "pcl_") && strings.HasSuffix(s.Name, "_v6"):
			_, _ = f.run(ctx, "", "add", "element", "inet", "flintwall", s.Name, "{ 2001:db8:99::7 }")
		}
	}
	out := matrixJSON(t, f)
	var ds []time.Duration
	for i := 0; i < 9; i++ {
		t0 := time.Now()
		matrixJSON(t, f)
		ds = append(ds, time.Since(t0))
	}
	slices.Sort(ds)
	t.Logf("matrix with the real nft: median %v (min %v, max %v), %d bytes; sources counted: %v",
		ds[4], ds[0], ds[8], len(out), strings.Contains(string(out), `"source-connection-limit-sources": 1`))
}
