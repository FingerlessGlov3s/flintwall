//go:build linux

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// no_new_privs is per thread: after dropPrivileges every thread of the process has it, those the
// runtime made before and those it makes after. The control is the status files being read at all,
// with more than one thread there.
func TestNoNewPrivsIsOnEveryThread(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("dropPrivileges refuses root")
	}
	// Make threads: goroutines locked to their own thread, blocked.
	var wg, ready sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		ready.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			ready.Done()
			<-stop
		}()
	}
	ready.Wait()
	defer func() { close(stop); wg.Wait() }()
	if err := dropPrivileges(); err != nil {
		t.Fatal(err)
	}
	// A thread made after the call.
	late := make(chan struct{})
	go func() { runtime.LockOSThread(); <-late }()
	defer close(late)
	files, _ := filepath.Glob("/proc/self/task/*/status")
	if len(files) < 2 {
		t.Fatalf("control: only %d thread status files", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if !strings.Contains(string(b), "NoNewPrivs:\t1") {
			t.Errorf("%s: no_new_privs isn't set", f)
		}
	}
}
