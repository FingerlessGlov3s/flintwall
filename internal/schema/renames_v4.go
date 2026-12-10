package schema

// A rename of schema version 4 (A-3602, A-3603). Same shape and same use as renamesV3: the one source of
// the migration, of the test that drives it and of the test that keeps the old words out of the code.
//
// The free-text fields are text types that take a number, a rate or a time as well as their word, so
// their words are not Closed: a stored rate or count is carried as it is, and only the old word is mapped.
var renamesV4 = buildRenamesV4()

func buildRenamesV4() []rename {
	var t []rename
	add := func(r ...rename) { t = append(t, r...) }
	one := func(w map[string]string, field string, paths ...string) {
		for _, p := range paths {
			add(rename{Path: p, Field: field, Words: w})
		}
	}

	// A switch named after what it switches, in place of enabled.
	add(
		rename{Path: "/system/backup", Field: "schedule-enabled", To: "schedule"},
		rename{Path: "/system/console", Field: "serial-enabled", To: "serial"},
		rename{Path: "/system/console", Field: "display-enabled", To: "display"},
	)

	// off becomes none.
	one(words("off", "none"), "log-default-per-source", "/firewall/policy")
	one(words("off", "none"), "source-connection-limit", "/firewall/policy")
	one(words("off", "none"), "source-connection-rate", "/firewall/policy")
	// never becomes none: the pool's scrub, and the self-tests, which share the schedule type.
	one(words("never", "none"), "scrub-schedule", "/system/disk")
	one(words("never", "none"), "smart-short-test", "/system/disk/health", "/system/disk/smart")
	one(words("never", "none"), "smart-long-test", "/system/disk/health", "/system/disk/smart")
	return t
}

// RenamesV4 is the table of version 4 renames, copied, for the tests that check it against the registry.
func RenamesV4() []RenameInfo {
	out := make([]RenameInfo, 0, len(renamesV4))
	for _, r := range renamesV4 {
		n := r.To
		if n == "" {
			n = r.Field
		}
		out = append(out, RenameInfo{Path: r.Path, Old: r.Field, New: n, Invert: r.Invert, Words: r.Words, Closed: r.Closed, ToBool: r.ToBool, Arg: r.Arg})
	}
	return out
}
