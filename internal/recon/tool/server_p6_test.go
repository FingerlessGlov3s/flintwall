package tool

import (
	"fmt"
	"strings"
	"testing"
)

// What a bandwidth server keeps of iperf3's output is bounded, on stdout and on stderr, and what
// it keeps is the end, which is where an error message is. The control is a short run, kept whole.
func TestBandwidthServerKeepsOnlyTheEndOfItsOutput(t *testing.T) {
	stdout, stderr := serverBuffers()
	for name, w := range map[string]*tailBuffer{"stdout": stdout, "stderr": stderr} {
		const lines = 200000 // some tens of megabytes at one line a stream a second, for a long run
		var total int
		for i := 0; i < lines; i++ {
			l := fmt.Sprintf("[  5]   %d.00-%d.00  sec  1.10 GBytes  9.41 Gbits/sec\n", i, i+1)
			total += len(l)
			w.Write([]byte(l))
		}
		if total < 10*maxKept {
			t.Fatalf("%s: only %d bytes written, the test does not exceed the bound", name, total)
		}
		if len(w.b) > 2*maxKept {
			t.Errorf("%s: %d bytes held after %d written", name, len(w.b), total)
		}
		if got := w.String(); !strings.HasSuffix(got, fmt.Sprintf("%d.00  sec  1.10 GBytes  9.41 Gbits/sec\n", lines)) || len(got) > maxKept {
			t.Errorf("%s: the kept end is %d bytes and ends %q", name, len(got), got[max(0, len(got)-40):])
		}
	}
	short, _ := serverBuffers()
	short.Write([]byte("iperf3: error - unable to start listener\n"))
	if short.String() != "iperf3: error - unable to start listener\n" || short.Dropped() != 0 {
		t.Errorf("control: a short run is not kept whole: %q", short.String())
	}
}
