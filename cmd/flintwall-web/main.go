// Command flintwall-web is the process that faces the network for the web UI and the REST API
// (A-1531). The core binds its sockets and starts it as an unprivileged account with no
// capabilities, passing the sockets as inherited files and a manifest of them in the environment.
// It holds no secret and no privilege: TLS, the Host and origin checks, the headers, the limits and
// the login pages are here, and every decision about who somebody is is the core's, over its web
// socket.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"flintwall.org/flintwall/internal/web"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("flintwall-web", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	if err := dropPrivileges(); err != nil {
		return fmt.Errorf("dropping privileges: %w", err)
	}
	var specs []web.ListenerSpec
	if err := json.Unmarshal([]byte(os.Getenv("FLINTWALL_WEB_LISTENERS")), &specs); err != nil || len(specs) == 0 {
		return fmt.Errorf("FLINTWALL_WEB_LISTENERS: no listeners given")
	}
	dir, sock := os.Getenv("FLINTWALL_WEB_DIR"), os.Getenv("FLINTWALL_WEB_SOCK")
	if dir == "" || sock == "" {
		return fmt.Errorf("FLINTWALL_WEB_DIR and FLINTWALL_WEB_SOCK are required")
	}
	// Held down in itself before it reads a byte from the network. A process that can't be is not run:
	// the exit status tells the core to raise the web-sandbox alarm, and nothing is served unconfined.
	if err := holdDown(dir); err != nil {
		log.Error("flintwall-web can't be held down, so it is not started", "error", err)
		os.Exit(web.ExitSandbox)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	reload := make(chan struct{}, 1)
	go func() {
		for range hup {
			select {
			case reload <- struct{}{}:
			default:
			}
		}
	}()
	_, err := web.Run(ctx, web.RunConfig{Listeners: specs, Dir: dir, DocsDir: web.DocsRoot, Core: web.UnixCore(sock), Log: log, Reload: reload,
		Open: func(s web.ListenerSpec) (net.Listener, error) {
			f := os.NewFile(uintptr(s.FD), fmt.Sprintf("listener-%d", s.FD))
			defer f.Close()
			return net.FileListener(f)
		}})
	if err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}
