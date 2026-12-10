package disk

import (
	"fmt"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/platform"
)

// notATA says a smartctl device type is one with no error recovery control to set: NVMe and SCSI (SAS)
// drives, which have no SCT command set. A drive behind a SAT bridge, or an ATA one, is not.
func notATA(typ string) bool {
	return strings.HasPrefix(typ, "nvme") || typ == "scsi"
}

// CommitWarnings is W-DISK-1: an error-recovery-time that has nothing to act on, for a disk that is not
// there now or is not an ATA drive. It reads what the last reading found, so it says nothing before
// the first reading is in (there is nothing to measure against), and only for a row that sets a value:
// leave changes nothing and is never warned about.
func (s *Subsystem) CommitWarnings(cfg *schema.Config) []schema.Problem {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastRead.IsZero() {
		return nil
	}
	var out []schema.Problem
	for _, r := range cfg.Rows(platform.SmartPath) {
		if r.Get("disabled").Bool() {
			continue
		}
		if erc := r.Get("error-recovery-time").Str(); erc == "" || erc == "leave" {
			continue
		}
		ser := strings.TrimPrefix(r.Get("disk").Str(), "serial:")
		rd, here := s.readings[ser]
		var why string
		switch {
		case !here:
			why = fmt.Sprintf("the disk %s is not there now, so error-recovery-time waits until it is, and is written when it appears", ser)
		case notATA(rd.Type):
			why = fmt.Sprintf("the disk %s is a %s drive, and only ATA drives have an error recovery time, so nothing is written to it", ser, rd.Type)
		default:
			continue
		}
		out = append(out, schema.Problem{Severity: schema.SevWarning, Code: "W-DISK-1", Path: platform.SmartPath, ID: r.ID, Field: "error-recovery-time", Rule: "not-ata", Message: why})
	}
	return out
}
