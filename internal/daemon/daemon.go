// Package daemon wires the engine, the reconciler and the API together. cmd/flintwalld
// calls it with the real subsystems, and the crash tests call it with fake ones, so
// the tests kill the same startup and shutdown code that ships.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// Config says how to run.
type Config struct {
	Root       string
	Socket     string
	Registry   *schema.Registry
	Subsystems func(*store.Secrets) ([]recon.Subsystem, error)
	KeySource  store.KeySource
	Options    commit.Options
	Identify   func(*http.Request) (commit.Actor, error)
	Log        *slog.Logger
	OnEngine   func(*commit.Engine) // after opening, before boot
	// Watch runs after boot and until shutdown, with the engine ready to reconcile. It's
	// how the state watcher and rate sampler start.
	Watch func(context.Context, *commit.Engine)
	// FirstConfig is a fresh install's config, for a box with no applied revision. Read only then, and
	// empty means this daemon doesn't take one. See commit.FirstConfig.
	FirstConfig   string
	SocketMode    fs.FileMode
	SkipIntegrity bool
	// SocketGID, if set, is the socket's group: the one every Flintwall user is in, so the
	// CLI they log in to can reach the API (A-144).
	SocketGID int
	// Shell is what /system/shell starts, as root.
	Shell string
	// Web is the web socket, for flintwall-web (A-1531). Nil serves none.
	Web *WebSocket
}

// WebSocket says where the core's web socket is. It is served beside the local socket, with the
// peer check that only the web process's uid passes.
type WebSocket struct {
	Path string
	// GID is the web account's group, which may connect.
	GID int
	// Options is read once the subsystems are built, so it can name the certificate responder and the
	// web subsystem's report. It is given the API server too, which the MCP endpoint drives (A-5603).
	Options func(*commit.Engine, *api.Server) api.WebOptions
}

// Run starts the daemon and blocks until ctx ends. Recovery finishes before the socket
// opens, so nothing can make a request, and no commit can start, until the box is at
// the right revision (boot sequence step 4).
func Run(ctx context.Context, cfg Config) error {
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	var err error
	opts := cfg.Options
	opts.Root, opts.Registry, opts.Log = cfg.Root, cfg.Registry, log
	if cfg.Shell != "" {
		opts.Shell = cfg.Shell
	}
	opts.KeySource = cfg.KeySource
	if opts.KeySource == nil {
		opts.KeySource = store.KeyFile{Path: filepath.Join(cfg.Root, "keys", "master.key"), Stores: commit.SecretStores(cfg.Root)}
	}
	// One secret store, shared: subsystems resolve references inside Apply, and they
	// must see a value as soon as the engine has stored it.
	if opts.Secrets, err = store.OpenSecrets(filepath.Join(cfg.Root, "secrets"), opts.KeySource, nowOr(opts.Now)); err != nil {
		return err
	}
	subs, err := cfg.Subsystems(opts.Secrets)
	if err != nil {
		return err
	}
	if opts.Graph, err = recon.NewGraph(subs...); err != nil {
		return err
	}
	e, err := commit.Open(opts)
	if err != nil {
		return fmt.Errorf("opening the stores: %w", err)
	}
	defer e.Close()
	if cfg.OnEngine != nil {
		cfg.OnEngine(e)
	}

	if cfg.FirstConfig != "" {
		rev, err := e.FirstConfig(ctx, func() ([]byte, error) { return os.ReadFile(cfg.FirstConfig) })
		if err != nil {
			return fmt.Errorf("first config: %w", err)
		}
		if rev != 0 {
			log.Info("the first config is in the log", "rev", rev, "file", cfg.FirstConfig)
		}
	}

	// With a keep-auth file for this version, logins are held through the boot's apply until the carry
	// is decided, so nobody logs in against this version's own users in between (A-1940). A boot that
	// fails leaves the hold, which runs out by itself.
	e.HoldLoginsForKeepAuth()
	res, err := e.Boot(ctx)
	if err != nil {
		return fmt.Errorf("boot: %w", err)
	}
	log.Info("boot resolved", "running", res.Running, "resolved", res.Resolved, "detail", res.Detail)
	// The users and keys a newer version left for this one with keep-auth, committed as the system
	// before the socket opens, so before any session (A-1882). A file that is refused raises its alarm
	// and the config's own users stand: the daemon goes on.
	ok, kerr := e.ApplyKeepAuth(ctx)
	if ok {
		log.Info("the users and keys carried over by keep-auth are applied")
	} else if kerr != nil {
		log.Error("keep-auth", "error", kerr)
	}
	e.LiftLoginHold(kerr)
	// Web sessions a planned restart saved come back before the socket opens (A-3501).
	if n, dropped, err := e.LoadWebSessions(); err != nil {
		log.Warn("the web sessions saved before the restart were not used", "error", err)
	} else if n+dropped > 0 {
		log.Info("web sessions kept across the planned restart", "kept", n, "let go", dropped)
	}

	identify := cfg.Identify
	if identify == nil {
		identify = api.PeerIdentity
	}
	srv, err := api.New(e, identify, log)
	if err != nil {
		return err
	}
	l, err := ListenUnix(cfg.Socket, cfg.SocketMode)
	if err != nil {
		return err
	}
	if cfg.SocketGID > 0 {
		if err := os.Chown(cfg.Socket, -1, cfg.SocketGID); err != nil {
			l.Close()
			return err
		}
	}
	defer os.Remove(cfg.Socket)

	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	// Stop the timers before the engine closes, or a tick could write to a closed log.
	defer func() {
		cancel()
		wg.Wait()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.Run(runCtx)
	}()
	if cfg.Watch != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg.Watch(runCtx, e)
		}()
	}
	if !cfg.SkipIntegrity {
		// After boot, not during: reading a long log must not delay anything else. Waited for at shutdown, as
		// the other loops are, and the walk stops with the context: a tick must not read a log that is
		// closing, and a walk cut short by a stop must not raise integrity-unchecked.
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Then again every few hours: the API's verify only reports, so a break made later
			// is found and raised here (A-1111).
			t := time.NewTicker(integrityEvery)
			defer t.Stop()
			for {
				if res, err := e.CheckIntegrityCtx(runCtx); err != nil {
					if runCtx.Err() != nil {
						return
					}
					// CheckIntegrity has raised integrity-unchecked: a failed walk is not silent.
					log.Error("integrity check", "error", err)
				} else if !res.OK() {
					log.Error("integrity check found a break", "detail", fmt.Sprintf("%+v", res))
				}
				select {
				case <-runCtx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	if cfg.Web != nil && cfg.Web.Path != "" {
		wl, err := ListenUnix(cfg.Web.Path, 0o660)
		if err != nil {
			return fmt.Errorf("the web socket: %w", err)
		}
		if cfg.Web.GID > 0 {
			if err := os.Chown(cfg.Web.Path, -1, cfg.Web.GID); err != nil {
				wl.Close()
				return err
			}
		}
		defer os.Remove(cfg.Web.Path)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := api.ServeWeb(runCtx, wl, srv.WebHandler(cfg.Web.Options(e, srv))); err != nil {
				log.Error("the web socket", "error", err)
			}
		}()
	}
	return api.Serve(runCtx, l, srv.Handler())
}

// integrityEvery is how often the daemon walks the commit and audit logs and raises a break.
const integrityEvery = 6 * time.Hour

func nowOr(now func() time.Time) func() time.Time {
	if now != nil {
		return now
	}
	return time.Now
}

// ListenUnix opens the local socket. A socket left by a crash is removed: nothing can
// be listening on it, as this daemon is what listens.
func ListenUnix(path string, mode fs.FileMode) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if mode == 0 {
		mode = 0o660
	}
	// Created with its final mode, so no account is let in before the chmod below (A-1496).
	l, err := listenUnixMode(path, mode)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
