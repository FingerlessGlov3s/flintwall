package api

import (
	"bufio"
	"bytes"
	"testing"
)

// A-4346: the shell relay's 'w' frame resizes the shell, rows first, between keys; a frame of the wrong length is
// ignored (the control that the size is read from the frame and not assumed).
func TestShellRelayResizeFrame(t *testing.T) {
	var b bytes.Buffer
	WriteFrame(&b, FrameData, []byte("ls"))
	WriteFrame(&b, FrameWindow, []byte{0, 51, 0, 192})
	WriteFrame(&b, FrameWindow, []byte{0, 9})
	WriteFrame(&b, FrameData, []byte("\r"))
	var keys string
	var sizes [][2]int
	readFrames(bufio.NewReader(&b), func(k []byte) error { keys += string(k); return nil }, func(r, c int) { sizes = append(sizes, [2]int{r, c}) })
	if keys != "ls\r" || len(sizes) != 1 || sizes[0] != [2]int{51, 192} {
		t.Fatalf("keys %q sizes %v", keys, sizes)
	}
}
