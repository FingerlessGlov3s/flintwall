package doh

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// Main runs the forwarder from its config file until SIGTERM: `flintwalld doh-forwarder -config FILE`.
func Main(args []string) int {
	fs := flag.NewFlagSet("doh-forwarder", flag.ContinueOnError)
	conf := fs.String("config", "", "the forwarder's config, which the core writes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	c, err := Load(*conf)
	if err != nil {
		log.Error("doh-forwarder", "error", err)
		return 1
	}
	f, err := New(c, log)
	if err != nil {
		log.Error("doh-forwarder", "error", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	log.Info("doh-forwarder listening", "on", c.Listen, "upstreams", len(c.Upstreams))
	if err := f.Serve(ctx); err != nil {
		log.Error("doh-forwarder", "error", err)
		return 1
	}
	return 0
}
