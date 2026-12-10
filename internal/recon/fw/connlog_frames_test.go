package fw

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
	"testing"
)

func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// The core sizes nothing from a count in a helper's frame before it has read the items:
// a 4-byte body claiming 20,000,000 items costs almost nothing (853 MiB before). The controls are
// a real stats frame and a real join frame, which decode.
func TestFrameCountsAreCheckedAgainstTheFrame(t *testing.T) {
	var body [4]byte
	binary.LittleEndian.PutUint32(body[:], 20_000_000)
	if n := allocated(func() {
		if _, _, ok := decodeStats(body[:]); ok {
			t.Error("a stats frame of a count and nothing decoded")
		}
		if _, ok := decodeJoins(body[:]); ok {
			t.Error("a join frame of a count and nothing decoded")
		}
	}); n > 1<<20 {
		t.Errorf("%d bytes allocated for 8 bytes of frame", n)
	}
	var stats bytes.Buffer
	le := func(v any) { binary.Write(&stats, binary.LittleEndian, v) }
	for range 2 {
		le(uint32(2))
		for i := range 2 {
			k := fmt.Sprintf("k%d", i)
			le(uint32(len(k)))
			stats.WriteString(k)
			le(uint64(i + 1))
		}
	}
	s, p, ok := decodeStats(stats.Bytes())
	if !ok || len(s) != 2 || len(p) != 2 || s["k1"] != 2 {
		t.Errorf("control stats: %v %v %v", s, p, ok)
	}
	var joins bytes.Buffer
	binary.Write(&joins, binary.LittleEndian, uint32(1))
	binary.Write(&joins, binary.LittleEndian, uint32(7))
	for range 5 {
		binary.Write(&joins, binary.LittleEndian, uint32(0))
	}
	if j, ok := decodeJoins(joins.Bytes()); !ok || len(j.rows) != 1 {
		t.Errorf("control joins: %v %v", j, ok)
	}
}

// A frame header that claims a large frame costs what arrives, and a frame that is cut short is an
// error.
func TestFrameReadFollowsWhatArrives(t *testing.T) {
	if n := allocated(func() {
		if _, err := readFrame(bytes.NewReader([]byte{1, 2, 3, 4}), 200<<20); err == nil {
			t.Error("a short frame was read")
		}
	}); n > 4<<20 {
		t.Errorf("%d bytes allocated for 4 bytes of frame", n)
	}
	b, err := readFrame(bytes.NewReader(bytes.Repeat([]byte{9}, 3<<20+5)), 3<<20+5)
	if err != nil || len(b) != 3<<20+5 || b[len(b)-1] != 9 {
		t.Errorf("control: %d bytes, %v", len(b), err)
	}
}

// Held lines stop at the helper's own limit and the rest are counted; a line already
// held is replaced, the control.
func TestHeldLinesAreCapped(t *testing.T) {
	c := &ConnLog{}
	line := func(s int) []byte { return []byte(fmt.Sprintf(`{"sequence":%d}`, s)) }
	var batch [][]byte
	for i := 1; i <= maxHeld+50; i++ {
		batch = append(batch, line(i))
	}
	c.helperHeld(bytes.Join(batch, []byte{'\n'}))
	if len(c.held) != maxHeld || c.heldRefused != 50 {
		t.Fatalf("held %d, refused %d", len(c.held), c.heldRefused)
	}
	c.helperHeld(line(1))
	if len(c.held) != maxHeld || c.heldRefused != 50 {
		t.Errorf("a line already held was refused: %d, %d", len(c.held), c.heldRefused)
	}
}
