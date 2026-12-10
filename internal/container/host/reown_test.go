package host

import "testing"

// ShiftID moves an id by where it is, not by how far: an id already in the new range, or outside the
// old one, stays. Range ends are the controls.
func TestShiftID(t *testing.T) {
	const base = 1_000_000
	for _, tc := range []struct {
		id       uint32
		from, to int64
		want     uint32
		moved    bool
	}{
		{0, 0, base, base, true},
		{1000, 0, base, base + 1000, true},
		{65535, 0, base, base + 65535, true},
		{65536, 0, base, 65536, false},             // past the range: not the container's
		{base + 1000, 0, base, base + 1000, false}, // moved already: a second name, or a rerun
		{base + 5, base, 0, 5, true},
		{5, base, 0, 5, false},
		{base + 65536, base, 0, base + 65536, false},
		{7, 0, 0, 7, false},
		{base + 70, base, base + 65536, base + 65536 + 70, true},
	} {
		got, moved := ShiftID(tc.id, tc.from, tc.to)
		if got != tc.want || moved != tc.moved {
			t.Errorf("ShiftID(%d, %d, %d) = %d, %v; want %d, %v", tc.id, tc.from, tc.to, got, moved, tc.want, tc.moved)
		}
	}
}
