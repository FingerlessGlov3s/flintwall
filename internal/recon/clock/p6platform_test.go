package clock

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func stampAt(dir string) int64 {
	b, err := os.ReadFile(filepath.Join(dir, "stamp"))
	if err != nil {
		return -1
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n
}

func hasTrusted(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "trusted"))
	return err == nil
}

// Chrony says it is synchronised when the NTP server's local-clock directive has it follow its own clock
// and no source answers. That is a clock nothing has checked: it is not written to the stamp, and the marker the
// shutdown stamp looks for is not made. The control is the same tracking line with a real source's reference id.
func TestTheLocalReferenceIsNotACheckedClock(t *testing.T) {
	ctx := context.Background()
	future := t0.AddDate(73, 0, 0).Unix()
	for _, c := range []struct {
		name  string
		refid string
		want  bool
	}{{"local reference", "7F7F0101", false}, {"local reference in lower case", "7f7f0101", false}, {"a source", "C0A80001", true}} {
		s, dir := newSub(t, &chrony{leap: "Normal", refid: c.refid}, &fakeSys{})
		s.WriteStamp(ctx)
		if got := stampAt(dir) == t0.Unix(); got != c.want {
			t.Errorf("%s: stamp written %v (stamp %d), want %v", c.name, got, stampAt(dir), c.want)
		}
		if hasTrusted(dir) != c.want {
			t.Errorf("%s: marker made %v, want %v", c.name, hasTrusted(dir), c.want)
		}
		// A hardware clock that came up wrong is not put on the stamp whichever way it is wrong.
		s2, dir2 := newSub(t, &chrony{leap: "Normal", refid: c.refid}, &fakeSys{})
		os.WriteFile(filepath.Join(dir2, "stamp"), []byte(strconv.FormatInt(future, 10)+"\n"), 0o644)
		s2.WriteStamp(ctx)
		wantLowered := c.want
		if lowered := stampAt(dir2) == t0.Unix(); lowered != wantLowered {
			t.Errorf("%s: a stamp ahead was lowered: %v, want %v", c.name, lowered, wantLowered)
		}
	}
}

// A-3030: synchronised time lowers the stamp only from an authenticated source or several that agree.
// Each refusal has its control: the same clock, behind the same stamp, with the one condition put right.
func TestOnlyTrustedTimeLowersTheStamp(t *testing.T) {
	ctx := context.Background()
	future := t0.AddDate(73, 0, 0).Unix()
	for _, c := range []struct {
		name string
		ch   chrony
		want bool // lowered
	}{
		{"one unauthenticated source", chrony{leap: "Normal", sources: oneSource}, false},
		{"one source with an authdata row that has no authentication", chrony{leap: "Normal", sources: oneSource, authdata: "192.0.2.1,None,0,0,0,0,0,0,0,0\n"}, false},
		{"one source, authdata of another", chrony{leap: "Normal", sources: oneSource, authdata: "192.0.2.9,NTS,0,0,0,0,0,0,0,0\n"}, false},
		{"no source selected yet", chrony{leap: "Normal", sources: "^,?,192.0.2.1,2,6,0,0,0,0,0\n"}, false},
		{"no sources at all", chrony{leap: "Normal", noSources: true}, false},
		{"one source over NTS", chrony{leap: "Normal", sources: oneSource, authdata: "192.0.2.1,NTS,0,0,0,0,0,0,0,0\n"}, true},
		{"one source with a symmetric key", chrony{leap: "Normal", sources: oneSource, authdata: "192.0.2.1,SK,1,0,0,0,0,0,0,0\n"}, true},
		{"two sources that agree", chrony{leap: "Normal"}, true},
		{"two sources, one not combined", chrony{leap: "Normal", sources: oneSource + "^,x,192.0.2.2,2,6,377,12,0,0,0\n"}, false},
		{"two sources, one the local reference", chrony{leap: "Normal", sources: oneSource + "#,+,127.127.1.0,0,6,377,12,0,0,0\n"}, false},
	} {
		ch := c.ch
		s, dir := newSub(t, &ch, &fakeSys{})
		os.WriteFile(filepath.Join(dir, "stamp"), []byte(strconv.FormatInt(future, 10)+"\n"), 0o644)
		s.WriteStamp(ctx)
		got := stampAt(dir)
		if lowered := got == t0.Unix(); lowered != c.want {
			t.Errorf("%s: the stamp is %d, lowered %v, want %v", c.name, got, lowered, c.want)
		}
		if !c.want && got != future {
			t.Errorf("%s: the stamp changed to %d though it was not to be lowered", c.name, got)
		}
		// The clock was checked either way, so the marker for the shutdown stamp is made, and that stamp goes forward only.
		if !hasTrusted(dir) {
			t.Errorf("%s: a clock a source checked was not marked", c.name)
		}
	}
	// Forward is never held back: one unauthenticated source moves a stamp that is behind.
	one := &chrony{leap: "Normal", sources: oneSource}
	s, dir := newSub(t, one, &fakeSys{})
	os.WriteFile(filepath.Join(dir, "stamp"), []byte(strconv.FormatInt(t0.Add(-time.Hour).Unix(), 10)+"\n"), 0o644)
	s.WriteStamp(ctx)
	if stampAt(dir) != t0.Unix() {
		t.Errorf("control: a stamp behind the clock was not moved forward by one source: %d", stampAt(dir))
	}
	// A hand set always lowers: the operator is the check.
	s3, dir3 := newSub(t, &chrony{}, &fakeSys{})
	os.WriteFile(filepath.Join(dir3, "stamp"), []byte(strconv.FormatInt(future, 10)+"\n"), 0o644)
	if _, err := s3.Action(ctx, "", "set", nil, "", map[string]any{"time": t0.Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if stampAt(dir3) != t0.Unix() {
		t.Errorf("a set by hand did not lower the stamp: %d", stampAt(dir3))
	}
}

// A box whose time client synchronises a minute after the core starts is looked at again soon, not at the
// hour: the marker and the stamp are there once it has. The control is the look before it synchronises, which
// writes nothing and does not make the marker, and the look after, which is the hourly one.
func TestTheClockIsLookedAtAgainSoonUntilItIsChecked(t *testing.T) {
	ch := &syncLater{chrony: chrony{leap: "Not synchronised"}}
	s, dir := newSub(t, &ch.chrony, &fakeSys{})
	s.o.Exec = ch.exec
	s.o.StampSoon = 20 * time.Millisecond
	s.o.StampEvery = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond)
	if hasTrusted(dir) || stampAt(dir) != -1 {
		t.Fatalf("control: the clock was marked or stamped before it synchronised (stamp %d)", stampAt(dir))
	}
	ch.setLeap("Normal")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !(hasTrusted(dir) && stampAt(dir) == t0.Unix()) {
		time.Sleep(10 * time.Millisecond)
	}
	if !hasTrusted(dir) || stampAt(dir) != t0.Unix() {
		t.Errorf("a minute after it synchronised there is no marker or stamp: marker %v, stamp %d", hasTrusted(dir), stampAt(dir))
	}
	// Once checked, the look is the hourly one: the short interval is not kept up.
	before := ch.trackingCalls()
	time.Sleep(150 * time.Millisecond)
	if after := ch.trackingCalls(); after != before {
		t.Errorf("control: after it was checked the clock was looked at %d more times at the short interval", after-before)
	}
	cancel()
	<-done
}

// syncLater is a chrony whose leap status a test changes while Run looks at it.
type syncLater struct {
	mu sync.Mutex
	chrony
}

func (c *syncLater) exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.chrony.exec(ctx, name, args...)
}

func (c *syncLater) setLeap(l string) {
	c.mu.Lock()
	c.chrony.leap = l
	c.mu.Unlock()
}

func (c *syncLater) trackingCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, a := range c.chrony.calls {
		if len(a) >= 2 && a[1] == "tracking" {
			n++
		}
	}
	return n
}
