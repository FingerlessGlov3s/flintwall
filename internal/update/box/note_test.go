package box

import (
	"testing"

	"flintwall.org/flintwall/internal/update/bootenv"
)

func TestNoteIsAZFSProperty(t *testing.T) {
	r := newRig(t)
	if err := r.u.Note("fw-1.0.0", "the one that worked"); err != nil {
		t.Fatal(err)
	}
	list, _ := r.u.bem().List(bootenv.Dataset("fw-1.0.0"))
	if len(list) == 0 || list[0].Note != "the one that worked" {
		t.Fatalf("%+v", list)
	}
	if err := r.u.Note("fw-1.0.0", ""); err != nil {
		t.Fatal(err)
	}
	list, _ = r.u.bem().List(bootenv.Dataset("fw-1.0.0"))
	if list[0].Note != "" {
		t.Errorf("not cleared: %q", list[0].Note)
	}
	if err := r.u.Note("fw-nope", "x"); err == nil {
		t.Error("a note on nothing")
	}
}
