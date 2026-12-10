package cli

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// A-4346: a relayed root shell is told each new size of the terminal after it opened, as the core's 'w' frame, rows
// first; a size that did not change sends nothing (the control), and nothing is sent after the shell ends.
func TestRelayedShellIsToldTheNewSize(t *testing.T) {
	var mu sync.Mutex
	w, h := 111, 27
	size := func() (int, int) { mu.Lock(); defer mu.Unlock(); return w, h }
	var got [][2]int
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		watchSize(size, 111, 27, func(cols, rows int) error {
			mu.Lock()
			got = append(got, [2]int{rows, cols})
			mu.Unlock()
			return nil
		}, done, time.Millisecond)
		close(finished)
	}()
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if len(got) != 0 {
		t.Fatalf("an unchanged size sent %v", got)
	}
	w, h = 192, 51 // the window maximised
	mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(done)
	<-finished
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != [2]int{51, 192} {
		t.Fatalf("sent %v, want one 51x192", got)
	}
	// The frame is what the core's relay reads: 'w', a length of 4, rows then columns.
	var b bytes.Buffer
	if err := writeFrame(&b, 'w', windowPayload(51, 192)); err != nil {
		t.Fatal(err)
	}
	f := b.Bytes()
	if f[0] != 'w' || binary.BigEndian.Uint16(f[1:]) != 4 || binary.BigEndian.Uint16(f[3:]) != 51 || binary.BigEndian.Uint16(f[5:]) != 192 {
		t.Fatalf("frame % x", f)
	}
}
