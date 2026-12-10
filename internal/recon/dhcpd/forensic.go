package dhcpd

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// pruneForensic removes each family's forensic log files older than forensic-log-days. Kea's
// legal_log hook starts a file a day, and never removes one.
func (s *Subsystem) pruneForensic(e *schema.Effective, now time.Time) {
	g := s.o.Guard
	if g == nil {
		g = clockguard.Shared
	}
	if s.o.Paths.LegalDir == "" || e == nil {
		g.Forget(forensicKind)
		return
	}
	// What is past its days is counted first for both families: a clock that stepped forward holds the cut,
	// and so does a pass that would take most of the files.
	var expired []string
	total := 0
	for family, path := range map[int]string{4: dhcpsrv.SettingsPath, 6: dhcpsrv.Settings6Path} {
		st := e.Rows(path)[0]
		days := st.Get("forensic-log-days").Int()
		files, _ := filepath.Glob(filepath.Join(s.o.Paths.LegalDir, fmt.Sprintf("dhcp%d-forensic.*", family)))
		total += len(files)
		if days <= 0 {
			continue
		}
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil && now.Sub(fi.ModTime()) > time.Duration(days)*24*time.Hour {
				expired = append(expired, f)
			}
		}
	}
	if !g.AllowFrom(forensicKind, len(expired), total, 8) {
		return
	}
	for _, f := range expired {
		if err := os.Remove(f); err == nil {
			s.o.Log.Info("forensic log file removed", "file", f)
		}
	}
}

// forensicKind names the forensic log files to the clock guard.
const forensicKind = "the DHCP forensic log files"
