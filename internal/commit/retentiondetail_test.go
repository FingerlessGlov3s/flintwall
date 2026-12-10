package commit

import (
	"strings"
	"testing"
)

func TestRetentionDetailSaysWhyTheGuardsRecordIsLost(t *testing.T) {
	note := "the clock guard's record could not be read, so every count begins again now."
	got := retentionDetail([]string{"audit log: refused"}, nil, note)
	if !strings.Contains(got, "audit log: refused") || !strings.Contains(got, note) {
		t.Errorf("a refusal being counted does not carry the store's note: %q", got)
	}
	// Controls: no note, nothing said of it; and a note with no refusal raises nothing by itself.
	if got := retentionDetail([]string{"audit log: refused"}, nil, ""); strings.Contains(got, "record") {
		t.Errorf("a note from nowhere: %q", got)
	}
	if got := retentionDetail(nil, nil, note); got != "" {
		t.Errorf("the store's note alone raised the alarm: %q", got)
	}
	if got := retentionDetail([]string{"a: x"}, []string{"b: let"}, note); !strings.Contains(got, "let through: b: let") {
		t.Errorf("a let-through note is lost: %q", got)
	}
}
