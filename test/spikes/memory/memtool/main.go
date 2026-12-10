// memtool is the load generator for the memory spike. Its point is to use almost no memory itself,
// since it runs on the 4 GB machine being measured.
//
//	memtool bgpfeed   serve a synthetic full BGP table, generated as it's sent
//	memtool bgpconn   connect to a BGP listener, and behave badly or well, then close
//	memtool ctfill    send packets that each create one conntrack entry
//	memtool hog       hold memory: a fixed size, or growing until the kernel kills it
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "bgpfeed":
		bgpFeed(args)
	case "bgpconn":
		bgpConn(args)
	case "ctfill":
		ctFill(args)
	case "hog":
		hog(args)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: memtool bgpfeed|bgpconn|ctfill|hog -h")
	os.Exit(2)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "memtool: "+format+"\n", a...)
	os.Exit(1)
}

// A small, seeded generator, so that every run sends exactly the same table.
type rng uint64

func (r *rng) next() uint64 {
	*r += 0x9E3779B97F4A7C15
	z := uint64(*r)
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}
