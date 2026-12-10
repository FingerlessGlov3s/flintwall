// aspd is the test tool for the alias-speed spike: it builds interval-set generations, applies them
// over netlink with github.com/google/nftables, extracts prefixes from MMDB files, and sends and
// checks probe traffic. It is throwaway test code, not product code. See README.md.
//
//	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o aspd .
package main

import (
	"fmt"
	"os"
	"runtime"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmds := map[string]func([]string) error{
		"gen":      cmdGen,
		"mutate":   cmdMutate,
		"classes":  cmdClasses,
		"render":   cmdRender,
		"count":    cmdCount,
		"nl":       cmdNL,
		"raw":      cmdRaw,
		"fuzz":     cmdFuzz,
		"agg":      cmdAgg,
		"nlparse":  cmdNLParse,
		"memwatch": cmdMemwatch,
		"mm":       cmdMM,
		"probe":    cmdProbe,
	}
	f, ok := cmds[os.Args[1]]
	if !ok {
		usage()
	}
	if err := f(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: aspd gen|mutate|classes|render|count|nl|raw|fuzz|mm|probe [flags]")
	os.Exit(2)
}

func heapReport() string {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return fmt.Sprintf("go_sys_kb=%d go_heap_sys_kb=%d go_total_alloc_kb=%d go_gc=%d", m.Sys/1024, m.HeapSys/1024, m.TotalAlloc/1024, m.NumGC)
}
