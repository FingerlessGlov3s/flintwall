//go:build schematest

package schema

import (
	"os"
	"strconv"
	"sync/atomic"
)

// A schematest build reads its schema version from FLINTWALL_SCHEMA_VERSION (1 or 2; 1 if unset), so
// one binary stands in for an image before a schema change and for the one after it, and the rules
// about an older box given a newer config, and the reverse, are tested before a real schema change
// exists (A-1398). Nothing ships built this way: the daemon says so at start.

// Version is the schema version this build writes.
var Version = func() int {
	if n, err := strconv.Atoi(os.Getenv("FLINTWALL_SCHEMA_VERSION")); err == nil && n >= 1 && n <= 2 {
		return n
	}
	return 1
}()

// SchemaTestBuild says this is a test build, for the daemon to log.
const SchemaTestBuild = true

// MigrationsApplied counts the runs of the one test migration, so a test can tell a config was migrated
// forward rather than read as it was.
var MigrationsApplied atomic.Int64

// Migrations has the one test migration, 1 to 2, which changes nothing in the document.
var Migrations = []Migration{{From: 1, Apply: func(map[string]any) error {
	MigrationsApplied.Add(1)
	return nil
}}}
