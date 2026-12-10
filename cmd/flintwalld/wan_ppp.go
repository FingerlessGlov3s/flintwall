package main

import (
	"flag"
	"log/slog"
	"path/filepath"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/l2tp"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/recon/ppp"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

// The PPP clients' own options.
var (
	pppdBin = flag.String("pppd", "/usr/sbin/pppd", "the pppd program, for /interface/pppoe-client and /interface/l2tp-client")
)

// newPPP makes the PPP clients' subsystem, and tells netdev the interfaces it makes are its own.
func newPPP(rt *wan.Runtime, root string, o wanOptions, secrets *store.Secrets, kernel *netdev.Kernel, log *slog.Logger) ([]recon.Subsystem, error) {
	dialer := l2tp.New(log)
	dialer.Kick, dialer.RouteReady = rt.Kick, l2tp.UnderlayReady
	opts := ppp.Options{Root: root, RunDir: filepath.Join(o.runDir, "ppp"), Pppd: *pppdBin, Log: log, Dialers: map[string]ppp.Dialer{ppp.KindL2TP: dialer}}
	if secrets != nil {
		opts.Secrets = secrets
	}
	s, err := ppp.New(rt, opts)
	if err != nil {
		return nil, err
	}
	if kernel != nil {
		kernel.OwnedElsewhere, kernel.UnderlayServers = s.Owns, s.UnderlayServers
	}
	return []recon.Subsystem{s}, nil
}
