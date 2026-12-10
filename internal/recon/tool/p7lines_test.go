package tool

import (
	"strings"
	"testing"
)

// A helper's line with no end is not held without bound. The bandwidth stream throws it away to its
// end and goes on with the next event; the watched run's writer shows it cut. Control: ordinary lines in
// pieces come through whole.
func TestLinesWithNoEndAreBounded(t *testing.T) {
	ctx, lines := watched()
	st := &iperfStream{ctx: ctx}
	junk := strings.Repeat("x", 64<<10)
	for i := 0; i < 40; i++ { // 2.5 MiB with no newline
		st.Write([]byte(junk))
	}
	if len(st.b) > maxStreamLine+len(junk) {
		t.Errorf("the stream holds %d bytes of one line", len(st.b))
	}
	st.Write([]byte("\n"))
	ev := `{"event":"start","data":{"connected":[{"local_host":"2001:db8::1","local_port":40000,"remote_host":"192.0.2.2","remote_port":5201}]}}` + "\n"
	st.Write([]byte(ev[:20]))
	st.Write([]byte(ev[20:]))
	if got := strings.Join(lines(), "\n"); !strings.Contains(got, "connected 2001:db8::1 port 40000 to 192.0.2.2 port 5201") {
		t.Errorf("the event after the long line was lost: %q", got)
	}

	ctx2, lines2 := watched()
	w := &lineWriter{ctx: ctx2}
	w.Write([]byte("hello\nwor"))
	w.Write([]byte("ld\n"))
	for i := 0; i < 5; i++ {
		w.Write([]byte(junk))
	}
	if len(w.b) > maxLineBytes+len(junk) {
		t.Errorf("the writer holds %d bytes", len(w.b))
	}
	got := lines2()
	if len(got) < 3 || got[0] != "hello" || got[1] != "world" {
		t.Errorf("lines: %q", got)
	}
}

// A udp traceroute with repeat and a high port keeps every probe's port a port, and the
// probes of one round distinct. Control: the default port gives the numbers it always did.
func TestTraceProbePortsStayInRange(t *testing.T) {
	sp := traceSpec{Port: 65400, MaxHops: 30, Queries: 1}
	n := 30
	for r := 0; r < 5000; r++ {
		seen := map[int]bool{}
		for h := 1; h <= 30; h++ {
			p := sp.Port + probeOffset(sp, r*n+h)
			if p > 65535 || p < sp.Port {
				t.Fatalf("round %d hop %d: port %d", r, h, p)
			}
			if seen[p] {
				t.Fatalf("round %d: port %d used twice", r, p)
			}
			seen[p] = true
		}
	}
	def := traceSpec{Port: 33434, MaxHops: 30, Queries: 1}
	if probeOffset(def, 19999+5) != 4 || probeOffset(def, 7) != 7 {
		t.Errorf("the default span changed: %d %d", probeOffset(def, 19999+5), probeOffset(def, 7))
	}
}
