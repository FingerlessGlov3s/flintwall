//go:build linux

package fw

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Pdeathsig is delivered when the OS thread that forked the child exits, not when the process does.
// The supervisor must therefore fork from a thread that lives exactly as long as it does: a locked
// one, which Go ends when the goroutine returns. A child forked from an unlocked goroutine's thread
// outlives the goroutine, as the control shows, so a runtime that retires that thread mid-run would
// kill a healthy helper. (The process's first thread is never ended by Go, so a goroutine that lands
// on it says nothing and the attempt is repeated.)

func forkWithPdeathsig(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// endsWithin reports whether the child ended within d, and by which signal. It reaps the child.
func endsWithin(cmd *exec.Cmd, d time.Duration) (bool, syscall.Signal) {
	ch := make(chan syscall.Signal, 1)
	go func() {
		cmd.Wait()
		sig := syscall.Signal(0)
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			sig = ws.Signal()
		}
		ch <- sig
	}()
	select {
	case sig := <-ch:
		return true, sig
	case <-time.After(d):
		cmd.Process.Kill()
		<-ch
		return false, 0
	}
}

func TestSupervisorForksFromAThreadThatEndsWithIt(t *testing.T) {
	// Several supervisors at once, each waiting for the rest in its spawn, so they are on different
	// threads and at most one of them is on the process's first.
	const n = 6
	var barrier sync.WaitGroup
	barrier.Add(n)
	type run struct {
		child *exec.Cmd
		first bool
		done  chan struct{}
	}
	runs := make([]*run, n)
	for i := range runs {
		r := &run{done: make(chan struct{})}
		runs[i] = r
		ctx, cancel := context.WithCancel(context.Background())
		h := &connHelper{}
		h.spawn = func(context.Context, *slog.Logger) (string, error) {
			r.first = syscall.Gettid() == os.Getpid()
			r.child = forkWithPdeathsig(t)
			barrier.Done()
			barrier.Wait()
			cancel()
			return "test", nil
		}
		go func() { h.run(ctx, slog.Default()); close(r.done) }()
	}
	checked := 0
	for _, r := range runs {
		<-r.done
		// run has returned, so the thread it forked from has ended, and the kernel ends the child.
		if r.first {
			r.child.Process.Kill()
			r.child.Wait()
			continue
		}
		checked++
		if ended, sig := endsWithin(r.child, 5*time.Second); !ended || sig != syscall.SIGKILL {
			t.Errorf("the child outlived the supervisor's thread (ended=%v signal=%v): the thread it was forked from isn't held, so the runtime could retire it under a running helper", ended, sig)
		}
	}
	if checked == 0 {
		t.Fatal("no supervisor ran off the process's first thread")
	}
}

// Control: the same fork from a goroutine that isn't locked is not tied to the goroutine, which is
// why the test above tells a locked supervisor from an unlocked one.
func TestUnlockedForkOutlivesTheGoroutine(t *testing.T) {
	var child *exec.Cmd
	done := make(chan struct{})
	go func() { child = forkWithPdeathsig(t); close(done) }()
	<-done
	if ended, _ := endsWithin(child, 500*time.Millisecond); ended {
		t.Skip("the runtime retired the thread on its own: the control can't show the difference this time")
	}
}
