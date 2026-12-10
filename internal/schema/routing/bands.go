package routing

// The updater's rule preferences. The updater's download-via rules are written by the
// update code with ip rule, and they have to run ahead of every rule that could take the updater's
// packets, so they take the lowest band: the health checks' band starts after it. The preference
// bands in recon/netdev's rules.go are the one record of every band, and take these two numbers from
// here, as the update code can't import that package.
const (
	// UpdaterPrefLo is the updater's blocker, which stops its packets while the others change.
	UpdaterPrefLo = 1
	// UpdaterPrefHi is the last of the blocker, eight lookups and the closing unreachable, with room.
	UpdaterPrefHi = 16
)
