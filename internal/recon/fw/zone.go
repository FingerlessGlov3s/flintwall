package fw

import (
	"os"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/tz"
)

// The box's time zone, for rows using time (A-117). The kernel compares the day and hour in UTC, and
// nft would turn local hours into UTC by its own zone as it loads them, and not the day. So the
// compiler writes UTC itself, nft always runs in UTC, and when the zone's offset changes, at a daylight
// saving change or when the zone itself changes, the text changes, and those rows are reloaded.

// localZone is the box's zone, from the one reader every schedule uses (A-1421).
func localZone() *time.Location { return tz.Local() }

// nftEnv runs nft in UTC, so it doesn't move the hours the compiler already wrote in UTC, and lists
// them back the same whatever the box's zone is.
func nftEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "TZ=") {
			out = append(out, kv)
		}
	}
	return append(out, "TZ=UTC")
}

// zoneMoved says the running table's rows using time were written for another offset than the
// zone has now.
func (s *Firewall) zoneMoved() bool {
	d := s.Running()
	if d == nil || d.Out == nil || !d.Out.TimeRows {
		return false
	}
	_, off := s.o.Now().In(localZone()).Zone()
	return off != d.Out.TZOffset
}
