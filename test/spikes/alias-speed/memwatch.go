package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// memInfo returns kernel memory (slab, vmalloc and per-CPU, as 06 counts it) and MemAvailable, in kB.
func memInfo() (kern, avail int64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 2 {
			continue
		}
		switch p[0] {
		case "Slab:", "VmallocUsed:", "Percpu:":
			v, _ := strconv.ParseInt(p[1], 10, 64)
			kern += v
		case "MemAvailable:":
			avail, _ = strconv.ParseInt(p[1], 10, 64)
		}
	}
	return kern, avail
}

// cmdMemwatch runs a command and reports its time and the system's memory around it. The peak is
// sampled every few milliseconds, and "settled" is measured after a wait, once freed memory is back.
func cmdMemwatch(args []string) error {
	fs := flag.NewFlagSet("memwatch", flag.ExitOnError)
	ms := fs.Int("ms", 5, "sample period")
	settle := fs.Float64("settle", 1.5, "seconds to wait before the settled reading")
	label := fs.String("label", "", "label")
	fs.Parse(args)
	a := fs.Args()
	k0, a0 := memInfo()
	cmd := exec.Command(a[0], a[1:]...)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	t0 := time.Now()
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	kPeak, aMin := k0, a0
	sample := func() {
		k, av := memInfo()
		if k > kPeak {
			kPeak = k
		}
		if av < aMin {
			aMin = av
		}
	}
	var werr error
	tick := time.NewTicker(time.Duration(*ms) * time.Millisecond)
	defer tick.Stop()
loop:
	for {
		select {
		case werr = <-done:
			break loop
		case <-tick.C:
			sample()
		}
	}
	wall := time.Since(t0)
	// Freeing happens after the command returns, so keep sampling briefly.
	end := time.Now().Add(time.Duration(*settle * float64(time.Second)))
	for time.Now().Before(end) {
		sample()
		time.Sleep(time.Duration(*ms) * time.Millisecond)
	}
	k1, _ := memInfo()
	ru := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	status := 0
	if werr != nil {
		status = 1
	}
	o := strings.ReplaceAll(strings.TrimSpace(out.String()), "\n", " | ")
	if len(o) > 400 {
		o = o[:400]
	}
	fmt.Printf("%s wall_ms=%.1f user_ms=%d sys_ms=%d rss_kb=%d kern_peak_kb=%d avail_drop_kb=%d kern_settled_kb=%d status=%d out: %s\n", *label,
		float64(wall.Microseconds())/1000, ru.Utime.Sec*1000+ru.Utime.Usec/1000, ru.Stime.Sec*1000+ru.Stime.Usec/1000, ru.Maxrss,
		kPeak-k0, a0-aMin, k1-k0, status, o)
	return nil
}
