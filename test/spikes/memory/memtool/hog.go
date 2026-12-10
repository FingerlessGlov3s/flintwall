package main

import (
	"flag"
	"fmt"
	"os"
	"syscall"
	"time"
)

// hog holds anonymous memory and keeps it resident, so nothing can treat it as idle.
//
//	-mb N          hold N MiB and wait to be killed
//	-grow-mb N     add N MiB every -every until the kernel kills this process
//	-log FILE      write the running total after each step, so the last value survives a kill
func hog(args []string) {
	fs := flag.NewFlagSet("hog", flag.ExitOnError)
	mb := fs.Int("mb", 0, "MiB to hold")
	grow := fs.Int("grow-mb", 0, "MiB to add at each step")
	every := fs.Duration("every", time.Second, "time between steps")
	logPath := fs.String("log", "", "file for the running total")
	fs.Parse(args)

	var log *os.File
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			die("%v", err)
		}
		log = f
	}

	var chunks [][]byte
	total := 0
	add := func(n int) {
		b, err := syscall.Mmap(-1, 0, n<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
		if err != nil {
			die("mmap %d MiB: %v", n, err)
		}
		touch(b)
		chunks = append(chunks, b)
		total += n
		if log != nil {
			fmt.Fprintf(log, "%d %d\n", time.Now().Unix(), total)
		}
	}

	if *mb > 0 {
		add(*mb)
	}
	if *grow > 0 {
		for {
			add(*grow)
			time.Sleep(*every)
		}
	}
	for {
		time.Sleep(30 * time.Second)
		for _, b := range chunks {
			touch(b)
		}
	}
}

func touch(b []byte) {
	for i := 0; i < len(b); i += 4096 {
		b[i]++
	}
}
