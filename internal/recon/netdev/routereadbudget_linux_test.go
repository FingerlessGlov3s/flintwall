//go:build linux

package netdev

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// ROUTE-READ-CHURN-1 (A-2838): a read for the route view that the table's churn keeps interrupting, or
// that is slow, stops at its budget and says the table is changing, instead of waiting out the kernel's
// retries (about two minutes at a million routes). Controls: a read that finishes in time returns its
// list and its error unchanged, and a read with no budget is never cut.

func TestReadBudget(t *testing.T) {
	var none *readBudget
	if none.over() {
		t.Error("a nil budget is spent")
	}
	none.sawInterrupt() // must not panic
	if (&readBudget{until: time.Now().Add(time.Hour)}).over() {
		t.Error("control: a budget with an hour left is spent")
	}
	if !(&readBudget{until: time.Now().Add(-time.Second)}).over() {
		t.Error("a budget whose time has passed is not spent")
	}
	b := &readBudget{until: time.Now().Add(time.Hour)}
	b.stopped.Store(true)
	if !b.over() {
		t.Error("a budget the caller stopped waiting on is not spent")
	}
}

func TestOverErrorSaysWhy(t *testing.T) {
	b := &readBudget{}
	slow := b.overError(15 * time.Second)
	b.sawInterrupt()
	changing := b.overError(15 * time.Second)
	for _, err := range []error{slow, changing} {
		if !errors.Is(err, recon.ErrViewChanging) {
			t.Errorf("%v is not ErrViewChanging", err)
		}
	}
	if !strings.Contains(changing.Error(), "was changing") || strings.Contains(slow.Error(), "was changing") || !strings.Contains(slow.Error(), "took more than") {
		t.Errorf("the two reasons read alike: %q and %q", slow, changing)
	}
}

// A read that never ends is cut at the limit, and while it still runs a second read is refused at once;
// after it ends the next read works.
func TestReadLimitedCutsASlowReadAndDoesNotPileUp(t *testing.T) {
	k := &Kernel{}
	release := make(chan struct{})
	var seen *readBudget
	var mu sync.Mutex
	t0 := time.Now()
	_, err := k.readLimited(50*time.Millisecond, func(b *readBudget) ([]KernelRoute, error) {
		mu.Lock()
		seen = b
		mu.Unlock()
		<-release
		return []KernelRoute{{Key: "late"}}, nil
	})
	if !errors.Is(err, recon.ErrViewChanging) || time.Since(t0) > 2*time.Second {
		t.Fatalf("the slow read gave %v after %s", err, time.Since(t0))
	}
	mu.Lock()
	if seen == nil || !seen.over() {
		t.Error("the read in hand was not told its caller stopped waiting")
	}
	mu.Unlock()
	if _, err := k.readLimited(time.Second, func(*readBudget) ([]KernelRoute, error) {
		t.Error("a second read began while the first still ran")
		return nil, nil
	}); !errors.Is(err, recon.ErrViewChanging) || !strings.Contains(err.Error(), "still finishing") {
		t.Errorf("the second read: %v", err)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for k.viewReading.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	list, err := k.readLimited(time.Second, func(*readBudget) ([]KernelRoute, error) { return []KernelRoute{{Key: "k"}}, nil })
	if err != nil || len(list) != 1 {
		t.Errorf("control: a read in time after the slow one ended: %v %v", list, err)
	}
	boom := errors.New("boom")
	if _, err := k.readLimited(time.Second, func(*readBudget) ([]KernelRoute, error) { return nil, boom }); !errors.Is(err, boom) || errors.Is(err, recon.ErrViewChanging) {
		t.Errorf("control: another error is passed on as it is: %v", err)
	}
}

// The dumps stop at a spent budget without asking the kernel again, and a read with no budget is whole.
// The kernel answers any process an RTM_GETROUTE dump, so this needs no root.
func TestDumpsStopAtASpentBudget(t *testing.T) {
	links, err := readLinks()
	if err != nil {
		t.Skipf("no links to read: %v", err)
	}
	keep := func([]byte) bool { return true }
	spent := func() *readBudget { return &readBudget{until: time.Now().Add(-time.Second)} }
	for name, read := range map[string]func(b *readBudget) ([]KernelRoute, error){
		"plain, kept":  func(b *readBudget) ([]KernelRoute, error) { return listRoutesFams(links, keep, []int{4, 6}, b) },
		"plain, whole": func(b *readBudget) ([]KernelRoute, error) { return listRoutesFams(links, nil, []int{4, 6}, b) },
		"one table": func(b *readBudget) ([]KernelRoute, error) {
			return listRoutesFamsTable(links, keep, []int{4, 6}, tableMain, b)
		},
		"one table, v6": func(b *readBudget) ([]KernelRoute, error) {
			return listRoutesFamsTable(links, keep, []int{6}, tableMain, b)
		},
	} {
		if _, err := read(spent()); !errors.Is(err, errReadOver) {
			t.Errorf("%s with a spent budget: %v, want the budget's error", name, err)
		}
		if _, err := read(nil); err != nil {
			t.Errorf("control, %s with no budget: %v", name, err)
		}
		if _, err := read(&readBudget{until: time.Now().Add(time.Minute)}); err != nil {
			t.Errorf("control, %s with a minute: %v", name, err)
		}
	}
}
