package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// A scan of the audit log (Verify, Read, the integrity check) no longer holds the lock every
// append needs, so a commit doesn't wait for one. The scan is held half way through, and an append
// must finish meanwhile. Measured before the change: at 200,000 entries an append waited 552 ms
// behind Verify and 418 ms behind Read(0,0). The scan still sees the log as it was when it started,
// so its answer doesn't change: the control.
func TestAuditScansDontHoldAppends(t *testing.T) {
	scans := map[string]func(a *Audit) (int, error){
		"Verify": func(a *Audit) (int, error) {
			n := 0
			b, err := a.VerifyEach(func(AuditEntry) { n++ })
			if b != nil {
				t.Errorf("break: %+v", b)
			}
			return n, err
		},
		"Read": func(a *Audit) (int, error) {
			es, err := a.Read(0, 0)
			return len(es), err
		},
		"Read from the index": func(a *Audit) (int, error) {
			es, err := a.Read(1500, 0)
			return len(es) + 1500, err
		},
	}
	for name, scan := range scans {
		t.Run(name, func(t *testing.T) {
			a, _ := openAudit(t)
			for i := 0; i < 2000; i++ {
				if err := a.Append(AuditEntry{Event: "e" + strconv.Itoa(i)}); err != nil {
					t.Fatal(err)
				}
			}
			appended := make(chan error, 1)
			waited := false
			calls := 0
			scanHook = func() {
				calls++
				if calls != 10 {
					return
				}
				go func() { appended <- a.Append(AuditEntry{Event: "during"}) }()
				select {
				case err := <-appended:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(2 * time.Second):
					waited = true
				}
			}
			t.Cleanup(func() { scanHook = nil })
			n, err := scan(a)
			scanHook = nil
			if err != nil {
				t.Fatal(err)
			}
			if waited {
				t.Error("an append waited for the scan")
				<-appended
			}
			if n != 2000 {
				t.Errorf("the scan saw %d entries, want the 2000 there when it started", n)
			}
			if calls < 10 {
				t.Fatalf("control: the scan read %d lines, so the hook never held it", calls)
			}
			if b, err := a.Verify(); err != nil || b != nil {
				t.Errorf("after: %+v %v", b, err)
			}
		})
	}
}

// Read starts from an index of line offsets rather than the first line, so paging through
// the log isn't a scan per page. The expected entries are worked from the numbering alone: Read(k,
// n) is k+1 to k+n. Across the index's strides, after a reopen, and with appends since; and with a
// line removed from the middle, where an entry's number isn't its line's and the index can't be
// trusted, it reads the whole log and still answers right.
func TestAuditReadFromTheIndex(t *testing.T) {
	a, dir := openAudit(t)
	const total = 3*indexStride + 100
	for i := 1; i <= total; i++ {
		if err := a.Append(AuditEntry{Event: "e" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(a *Audit, last int64, label string) {
		t.Helper()
		for _, after := range []int64{0, 1, indexStride - 1, indexStride, indexStride + 1, 2*indexStride - 1, 2 * indexStride, 2500, last - 1, last} {
			for _, limit := range []int{0, 1, 50} {
				es, err := a.Read(after, limit)
				if err != nil {
					t.Fatal(err)
				}
				want := int(last - after)
				if limit > 0 && want > limit {
					want = limit
				}
				if len(es) != want {
					t.Errorf("%s: Read(%d, %d) gave %d entries, want %d", label, after, limit, len(es), want)
					continue
				}
				for i, e := range es {
					if e.Seq != after+int64(i)+1 || e.Event != "e"+strconv.FormatInt(e.Seq, 10) && e.Event != "more" {
						t.Errorf("%s: Read(%d, %d)[%d] is %d %s", label, after, limit, i, e.Seq, e.Event)
						break
					}
				}
			}
		}
	}
	check(a, total, "written")
	a.Close()
	a2, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	check(a2, total, "reopened")
	for i := 0; i < indexStride; i++ {
		if err := a2.Append(AuditEntry{Event: "more"}); err != nil {
			t.Fatal(err)
		}
	}
	check(a2, total+indexStride, "appended after a reopen")
	a2.Close()

	// A line taken out of the middle: entries after it are on the line before their number.
	p := filepath.Join(dir, "audit.log")
	data, _ := os.ReadFile(p)
	lines := bytes.SplitAfter(data, []byte("\n"))
	lines = append(lines[:100], lines[101:]...)
	if err := os.WriteFile(p, bytes.Join(lines, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	a3, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer a3.Close()
	es, err := a3.Read(2*indexStride, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 3 || es[0].Seq != 2*indexStride+1 {
		t.Errorf("with a line removed, Read(%d, 3) gave %+v", 2*indexStride, es)
	}
	if b, _ := a3.Verify(); b == nil {
		t.Error("control: the removed line isn't a break")
	}
}

// Verifying the commit log reads every retained snapshot, and no longer holds the lock that
// Head, Status, Append and SetOutcome need while it does. Measured before the change: 2000
// revisions of 50 kB held Head for 332 ms. A commit and a status read finish while Verify is held
// half way; Verify's answer is that of the log when it started.
func TestLogVerifyDoesntHoldCommits(t *testing.T) {
	l, _ := logWith(t, 20)
	done := make(chan error, 1)
	waited, calls := false, 0
	logScanHook = func() {
		calls++
		if calls != 5 {
			return
		}
		go func() {
			l.Head()
			r := newRecord("during")
			r.Parent = l.Running()
			err := l.Append(r)
			if err == nil {
				err = l.SetOutcome(Outcome{Rev: r.Rev, Status: Applied, Time: fixedNow()})
			}
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			waited = true
		}
	}
	t.Cleanup(func() { logScanHook = nil })
	b := l.Verify()
	logScanHook = nil
	if waited {
		t.Error("a commit waited for Verify")
		<-done
	}
	if b != nil {
		t.Errorf("a commit during Verify made a break: %+v", b)
	}
	if calls < 5 {
		t.Fatalf("control: Verify read %d revisions, so the hook never held it", calls)
	}
	if b := l.Verify(); b != nil || l.Head() != 21 {
		t.Errorf("after: %+v head %d", b, l.Head())
	}
}

// A prune that runs while Verify reads removes files the read expected. That's not a break: Verify
// checks again under the lock. A changed record is still a break: the control.
func TestLogVerifyDuringAPrune(t *testing.T) {
	l, p := logWith(t, 20)
	calls := 0
	logScanHook = func() {
		calls++
		if calls == 3 {
			if err := l.Prune(10); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { logScanHook = nil })
	b := l.Verify()
	logScanHook = nil
	if b != nil {
		t.Errorf("a prune during Verify looks like a break: %+v", b)
	}
	if l.First() != 10 {
		t.Fatalf("control: the prune didn't run: first %d", l.First())
	}
	name := filepath.Join(p, recordName(15))
	data, _ := os.ReadFile(name)
	if err := os.WriteFile(name, bytes.Replace(data, []byte(`"m"`), []byte(`"x"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if b := l.Verify(); b == nil || b.Rev != 16 {
		t.Errorf("a changed record: %+v", b)
	}
}

// A-4057: the daemon's integrity walk stops with its context, so a stop of the core during a
// walk does not leave it reading a log that is closing. The audit walk, cut part way, answers with the
// context's error and has read only part of the log; the same walk with a live context reads it all (the
// control). The commit log's walk does the same.
func TestAuditWalkStopsWithItsContext(t *testing.T) {
	a, _ := openAudit(t)
	for i := 0; i < 500; i++ {
		if err := a.Append(AuditEntry{Event: "e" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := 0
	scanHook = func() {
		if seen++; seen == 50 {
			cancel()
		}
	}
	t.Cleanup(func() { scanHook = nil })
	read := 0
	_, err := a.VerifyEachCtx(ctx, func(AuditEntry) { read++ })
	scanHook = nil
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a walk whose context ended answered %v", err)
	}
	if read >= 500 {
		t.Errorf("the walk read all %d entries after it was stopped", read)
	}
	// Control: a live context reads everything and finds no break.
	read = 0
	b, err := a.VerifyEachCtx(context.Background(), func(AuditEntry) { read++ })
	if err != nil || b != nil || read != 500 {
		t.Errorf("control: %+v %v after %d entries", b, err, read)
	}
}

func TestLogWalkStopsWithItsContext(t *testing.T) {
	l, _ := logWith(t, 20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	logScanHook = func() {
		if calls++; calls == 5 {
			cancel()
		}
	}
	t.Cleanup(func() { logScanHook = nil })
	b, err := l.VerifyCtx(ctx)
	logScanHook = nil
	if !errors.Is(err, context.Canceled) || b != nil {
		t.Errorf("a walk whose context ended answered %+v, %v", b, err)
	}
	if calls >= 20 {
		t.Errorf("the walk read all %d revisions after it was stopped", calls)
	}
	// Control: a live context walks it all.
	if b, err := l.VerifyCtx(context.Background()); err != nil || b != nil {
		t.Errorf("control: %+v %v", b, err)
	}
}
