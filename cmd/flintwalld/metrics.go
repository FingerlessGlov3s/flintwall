package main

import "path/filepath"

// metricsDirOf is --metrics-dir: none keeps the traffic history in memory only, and empty is the metrics dataset's
// place under the clock directory (/var/lib/flintwall/metrics on a box, A-4320).
func metricsDirOf(flagValue, clockDir string) string {
	switch flagValue {
	case "none":
		return ""
	case "":
		return filepath.Join(clockDir, "metrics")
	}
	return flagValue
}
