package main

import (
	"context"
	"flag"
	"log/slog"
	"path/filepath"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/ra"
	"flintwall.org/flintwall/internal/wan"
)

// Router advertisements' own options.
var (
	radvdBin  = flag.String("radvd", "/usr/sbin/radvd", "the radvd program, for /ipv6/nd")
	radvdUser = flag.String("radvd-user", "radvd", "the account radvd drops to. Empty keeps it root")
	raSub     *ra.Subsystem
)

// newRA makes the router advertisement subsystem.
func newRA(rt *wan.Runtime, root string, o wanOptions, log *slog.Logger) (recon.Subsystem, error) {
	s, err := ra.New(rt, ra.Options{Root: root, RunDir: filepath.Join(o.runDir, "radvd"), Radvd: *radvdBin, User: *radvdUser, Log: log})
	if err != nil {
		return nil, err
	}
	raSub = s
	return s, nil
}

// runRA follows the counters and listens for other routers.
func runRA(ctx context.Context) {
	if raSub != nil {
		raSub.Run(ctx)
	}
}
