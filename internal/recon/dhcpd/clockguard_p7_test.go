package dhcpd

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// The forensic files past forensic-log-days are removed as time passes, and are not removed when
// the clock has stepped forward; both families, because the IPv6 files are a separate glob.
func TestForensicFilesAreHeldAfterAForwardClockStep(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	cb := schema.EmptyConfig().Edit()
	for i, path := range []string{dhcpsrv.SettingsPath, dhcpsrv.Settings6Path} {
		o := reg.Object(path)
		v, err := o.Field("forensic-log-days").Type.Normalize(14)
		if err != nil {
			t.Fatal(err)
		}
		cb.Put(path, schema.NewRow(schema.SingletonID, "").With("forensic-log-days", v))
		_ = i
	}
	e := &schema.Effective{Registry: reg, Config: cb.Done()}

	run := func(step bool) (left int) {
		dir := t.TempDir()
		now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
		var el time.Duration
		for _, fam := range []int{4, 6} {
			for age := 1; age <= 20; age++ { // eight of twenty are past 14 days after two more
				f := filepath.Join(dir, fmt.Sprintf("dhcp%d-forensic.%d", fam, age))
				if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				mt := now.Add(-time.Duration(age) * 24 * time.Hour)
				_ = os.Chtimes(f, mt, mt)
			}
		}
		g := clockguard.New(func() time.Time { return now }, func() time.Duration { return el })
		g.Check()
		s := &Subsystem{o: Options{Paths: kea.Paths{LegalDir: dir}, Log: slog.Default(), Guard: g}}
		// Two days later, passing or stepped: the files that were fourteen and thirteen days old go past.
		now = now.Add(2 * 24 * time.Hour)
		if !step {
			el += 2 * 24 * time.Hour
		}
		s.pruneForensic(e, now)
		files, _ := filepath.Glob(filepath.Join(dir, "dhcp*-forensic.*"))
		return len(files)
	}
	if got := run(false); got != 24 {
		t.Fatalf("control: time passing left %d of 40 files, want the 16 old ones gone", got)
	}
	if got := run(true); got != 40 {
		t.Errorf("a forward step removed forensic files: %d of 40 left", got)
	}
}
