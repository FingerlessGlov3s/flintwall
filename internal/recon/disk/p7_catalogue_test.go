package disk

import (
	"context"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/platform"
)

// W-DISK-1: an error-recovery-time on a disk that isn't there, or that isn't ATA, warns; on an ATA disk
// that is there (the control), with leave, or before the first reading, it does not.
func TestErrorRecoveryTimeWarnings(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	row := func(b *schema.Builder, id string, f map[string]any) {
		r := schema.NewRow(id, "")
		for k, v := range f {
			val, err := reg.Object(platform.SmartPath).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatal(err)
			}
			r = r.With(k, val)
		}
		b.Put(platform.SmartPath, r)
	}
	b := schema.EmptyConfig().Edit()
	row(b, "01J00000000000000000000001", map[string]any{"disk": "serial:SATA1", "error-recovery-time": "70,70"})
	row(b, "01J00000000000000000000002", map[string]any{"disk": "serial:NVME1", "error-recovery-time": "70,70"})
	row(b, "01J00000000000000000000003", map[string]any{"disk": "serial:GONE1", "error-recovery-time": "70,70"})
	row(b, "01J00000000000000000000004", map[string]any{"disk": "serial:NVME2", "error-recovery-time": "leave"})
	row(b, "01J00000000000000000000005", map[string]any{"disk": "serial:GONE2", "error-recovery-time": "70,70", "disabled": true})
	cfg := b.Done()
	s := New(Options{Dir: t.TempDir()})
	if got := s.CommitWarnings(cfg); len(got) != 0 {
		t.Fatalf("before the first reading: %v", got)
	}
	s.mu.Lock()
	s.lastRead = time.Unix(1772000000, 0)
	s.readings = map[string]Reading{"SATA1": {Serial: "SATA1", Device: "/dev/sda", Type: "sat"}, "NVME1": {Serial: "NVME1", Device: "/dev/nvme0", Type: "nvme"},
		"NVME2": {Serial: "NVME2", Device: "/dev/nvme1", Type: "nvme"}}
	s.mu.Unlock()
	got := s.CommitWarnings(cfg)
	by := map[string]schema.Problem{}
	for _, p := range got {
		if p.Code != "W-DISK-1" || p.Severity != schema.SevWarning || p.Field != "error-recovery-time" {
			t.Errorf("a wrong problem: %+v", p)
		}
		by[p.ID] = p
	}
	if len(got) != 2 || by["01J00000000000000000000002"].Message == "" || by["01J00000000000000000000003"].Message == "" {
		t.Fatalf("want the NVMe disk and the absent one, got %v", got)
	}
	if !strings.Contains(by["01J00000000000000000000002"].Message, "nvme") || !strings.Contains(by["01J00000000000000000000003"].Message, "not there") {
		t.Errorf("the reasons: %v", got)
	}
	// The status says it where the setting's own answer would be empty.
	eff := &schema.Effective{Registry: reg, Config: cfg}
	for id, want := range map[string]string{"01J00000000000000000000002": "not supported: nvme drive", "01J00000000000000000000003": "disk not there", "01J00000000000000000000001": ""} {
		r, _ := eff.Row(platform.SmartPath, id)
		st, err := s.Status(context.Background(), r)
		if err != nil || st["error-recovery-time-actual"] != want {
			t.Errorf("%s status: %v %v, want %q", id, st, err, want)
		}
	}
}
