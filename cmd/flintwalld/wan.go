package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"path/filepath"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	birdrecon "flintwall.org/flintwall/internal/recon/bird"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/recon/pools"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

// wanOptions say where the WAN clients' daemons and their files are. Each client's own
// options are beside these, in its own file.
type wanOptions struct {
	hook, hookSocket, runDir string
	// BIRD's, for BGP, OSPF, BFD and RPKI (M11), which run beside the WAN daemons.
	bird, birdRunDir string
	// checkState is where what each health check knows is kept across a restart of the core.
	checkState string
}

func (o *wanOptions) flags() {
	flag.StringVar(&o.hook, "hook", "/usr/libexec/flintwall/flintwall-hook", "the hook pppd and dhcpcd run, which reports to the core")
	flag.StringVar(&o.hookSocket, "hook-socket", "/run/flintwall/hook.sock", "where the hook reports to")
	flag.StringVar(&o.runDir, "wan-run-dir", "/run/flintwall/wan", "where the WAN daemons' generated config goes")
	flag.StringVar(&o.bird, "bird", "/usr/sbin/bird", "BIRD, for BGP, OSPF, BFD and RPKI")
	flag.StringVar(&o.birdRunDir, "bird-run-dir", birdrecon.DefaultRunDir, "where BIRD's control sockets and pid file go: a directory BIRD's user is given, so nothing else may be in it")
	flag.StringVar(&o.checkState, "check-state-file", "/run/flintwall/check-state.json", "where what each health check knows is kept, so a restart of the core starts each where it was. On a tmpfs, so a reboot starts each at its initial-state. Empty keeps nothing")
}

// newWAN makes the runtime the WAN clients share, and their subsystems.
func newWAN(root string, reg *schema.Registry, o wanOptions, secrets *store.Secrets, kernel *netdev.Kernel, log *slog.Logger) (*wan.Runtime, []recon.Subsystem, error) {
	rt := wan.New(reg, log, nil)
	rt.HookPath, rt.HookSocket = o.hook, o.hookSocket
	// The checked copies of advertised defaults, which netdev hears (A-1750).
	if kernel != nil {
		rt.Add(kernel)
	}
	if err := rt.Hooks.Listen(o.hookSocket); err != nil {
		return nil, nil, err
	}
	// The run directory is shared, and a daemon that drops to its own user, as radvd does, has
	// to pass through it to reread its config. Each client's own directory below it is as private
	// as that client needs, but whichever client came first mustn't decide this one's mode.
	if err := os.MkdirAll(o.runDir, 0o755); err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(o.runDir, 0o755); err != nil {
		return nil, nil, err
	}
	_ = filepath.Join(root, "wan")
	subs := []recon.Subsystem{pools.New(rt)}
	raS, err := newRA(rt, root, o, log)
	if err != nil {
		return nil, nil, err
	}
	subs = append(subs, raS)
	dhcpS, err := newDHCP(rt, root, o, kernel, log)
	if err != nil {
		return nil, nil, err
	}
	subs = append(subs, dhcpS)
	pppS, err := newPPP(rt, root, o, secrets, kernel, log)
	if err != nil {
		return nil, nil, err
	}
	subs = append(subs, pppS...)
	// Each client adds its subsystems here, from its own file.
	return rt, subs, nil
}

// runWAN serves the hooks and reconciles after WAN events, until ctx ends.
func runWAN(ctx context.Context, e *commit.Engine, rt *wan.Runtime) {
	rt.SetPublish(e.Publish)
	go runRA(ctx)
	go runDHCP(ctx)
	rt.Run(ctx, func(ctx context.Context, cause string) error {
		// A WAN client asks for a pass once it publishes what it holds now (a lease's address, its gateway, the
		// settings that go with it): what the pass writes is that, not drift (A-5406).
		_, err := e.Reconcile(recon.WithFollows(ctx, "what a WAN client published"), cause)
		return err
	})
}
