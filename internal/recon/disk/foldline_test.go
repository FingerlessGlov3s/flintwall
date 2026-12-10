package disk

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/tz"
)

// The test binary stands in for `zpool events -f -v -H`: with FW_FAKE_ZPOOL_EVENTS set it prints a flood of
// ereports of one class on one pool, a second class once, and some bookkeeping events, then stays open as a
// followed stream does (DISK-FOLDLINE-LAB-1).
func TestMain(m *testing.M) {
	if n := os.Getenv("FW_FAKE_ZPOOL_EVENTS"); n != "" {
		var count int
		fmt.Sscan(n, &count)
		fakeZpoolEvents(count)
		time.Sleep(time.Hour) // killed with its context, as a followed stream is only ended by its reader
	}
	os.Exit(m.Run())
}

func fakeZpoolEvents(n int) {
	at := time.Now().In(tz.Local())
	emit := func(class string) {
		fmt.Printf("%s %s\n", at.Format(eventTime), class)
		fmt.Printf("        class = \"%s\"\n        pool = \"zroot\"\n        vdev_path = \"/dev/sdb2\"\n\n", class)
		at = at.Add(time.Millisecond)
	}
	for i := 0; i < n; i++ {
		emit("ereport.fs.zfs.io")
	}
	emit("ereport.fs.zfs.checksum")
	for i := 0; i < 3; i++ {
		emit("sysevent.fs.zfs.history_event")
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// DISK-FOLDLINE-LAB-1: a flood of one class of ereport on one pool is one "zfs event" line, and when the window ends one
// "zfs events repeated" line with the count of the rest: read from the core's own log, in a unit run on a flooded
// stand-in for zpool events, because the box that lost its disk cannot be asked for its log. The controls: a
// second class has a line of its own and no count, bookkeeping events are never folded, and with the burst of one
// the count line is not made.
func TestAFloodOfEreportsIsOneLineAndACount(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the fold window")
	}
	for _, c := range []struct {
		name  string
		n     int
		count int // the count the fold line must read, 0 for no fold line
	}{{"a flood of 400", 400, 399}, {"one only", 1, 0}} {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("FW_FAKE_ZPOOL_EVENTS", fmt.Sprint(c.n))
		buf := &lockedBuf{}
		log := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		s := New(Options{Dir: t.TempDir(), Zpool: exe, Log: log, Now: time.Now})
		ctx, cancel := context.WithCancel(context.Background())
		go s.follow(ctx, func(string) {})
		repeated := regexp.MustCompile(`zfs events repeated.*class=ereport\.fs\.zfs\.io.* count=(\d+)`)
		deadline := time.Now().Add(2*FloodWindow + 2*time.Second)
		for time.Now().Before(deadline) {
			// A fold line is made when the first window after the burst ends; with no burst nothing comes, so the
			// whole wait is spent to be sure.
			if c.count > 0 && repeated.MatchString(buf.String()) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		cancel()
		out := buf.String()
		ioLines := strings.Count(out, `msg="zfs event"`) // all classes; split below
		perClass := func(class string) int {
			n := 0
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, `msg="zfs event"`) && strings.Contains(l, "class="+class) {
					n++
				}
			}
			return n
		}
		if got := perClass("ereport.fs.zfs.io"); got != 1 {
			t.Errorf("%s: %d lines for the flooded class, want 1 (of %d event lines)\n%s", c.name, got, ioLines, out)
		}
		if got := perClass("ereport.fs.zfs.checksum"); got != 1 {
			t.Errorf("%s: the second class has %d lines, want its own 1", c.name, got)
		}
		if got := perClass("sysevent.fs.zfs.history_event"); got != 3 {
			t.Errorf("%s: bookkeeping events logged %d times, want 3: they are not folded", c.name, got)
		}
		m := repeated.FindStringSubmatch(out)
		switch {
		case c.count > 0 && m == nil:
			t.Errorf("%s: no count line in the log:\n%s", c.name, out)
		case c.count > 0 && m[1] != fmt.Sprint(c.count):
			t.Errorf("%s: the count line reads %s, want %d", c.name, m[1], c.count)
		case c.count == 0 && m != nil:
			t.Errorf("%s: a count line for a burst of one: %v", c.name, m)
		}
	}
}
