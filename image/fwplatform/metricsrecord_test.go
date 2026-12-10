package main

import (
	"strings"
	"testing"
)

// A-4351: the metrics dataset is made with 16K records, as the traffic history writes small buckets in place; the
// control is that no other dataset is given that size.
func TestMetricsDatasetHasSmallRecords(t *testing.T) {
	for _, args := range runtimeDatasets("fw-1.0.0", 100<<30, Platform{MetricsMiB: 512, ReservedMiB: 1024}) {
		line := strings.Join(args, " ")
		has := strings.Contains(" "+line+" ", " recordsize=16K ")
		if name := args[len(args)-1]; (name == "zroot/data/metrics") != has {
			t.Errorf("%s: recordsize=16K is %v: %s", name, has, line)
		}
	}
}