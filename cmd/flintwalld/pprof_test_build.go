//go:build flintwall_test

package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
)

// pprofFlag is only in a test build: Go's profiler on a loopback address, for measuring the core
// under load in the lab (the throughput suite's profile step). The shipped build has no such flag.
func pprofFlag() *string {
	return flag.String("pprof-listen", "", "serve Go's profiler on this loopback host:port. Only a test build has this")
}

// startPprof serves the profiler, refusing any address that isn't loopback.
func startPprof(log *slog.Logger, addr string) error {
	if addr == "" {
		return nil
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().IsLoopback() {
		return fmt.Errorf("--pprof-listen %q: a loopback address and port only", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	log.Warn("the profiler is listening, as --pprof-listen says", "address", addr)
	go func() { _ = http.Serve(ln, mux) }()
	return nil
}
