package main

import (
	"context"
	"flag"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	"flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/recon/relay"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/pool"
)

// dhcpOptions say where Kea and its files are (A-301).
type dhcpOptions struct {
	kea4, kea6, lfc, hooksDir, user string
	runDir, dataDir, legalDir       string
	hook, hookSocket                string
	off                             bool
}

func (o *dhcpOptions) flags() {
	flag.StringVar(&o.kea4, "kea-dhcp4", "/usr/sbin/kea-dhcp4", "the DHCPv4 server")
	flag.StringVar(&o.kea6, "kea-dhcp6", "/usr/sbin/kea-dhcp6", "the DHCPv6 server")
	flag.StringVar(&o.lfc, "kea-lfc", "/usr/sbin/kea-lfc", "Kea's lease file compactor")
	flag.StringVar(&o.hooksDir, "kea-hooks-dir", "/usr/lib/kea/hooks", "Kea's hook libraries")
	flag.StringVar(&o.user, "kea-user", "kea", "the account Kea runs as, by name or as uid:gid; not one of the helper accounts whose traffic the firewall drops. Empty runs it as root")
	flag.StringVar(&o.runDir, "kea-run-dir", "/run/flintwall/kea", "Kea's generated config, control sockets and pid files")
	flag.StringVar(&o.dataDir, "kea-data-dir", "/var/lib/kea", "Kea's lease files and DHCPv6 DUID, on the state dataset")
	flag.StringVar(&o.legalDir, "kea-legal-dir", defaultLegalDir, "the forensic log: Kea's user's, in a directory only root can change")
	flag.StringVar(&o.hook, "kea-hook", "/usr/libexec/flintwall/flintwall-kea-hook", "what Kea's run_script runs for lease events")
	flag.StringVar(&o.hookSocket, "kea-hook-socket", "/run/flintwall/kea-hook.sock", "where the lease hook reports")
	flag.BoolVar(&o.off, "no-dhcp", false, "leave the DHCP servers and relays out, for a box with no Kea")
}

// defaultLegalDir is where Kea's forensic log goes. It was /var/log/flintwall/dhcp, inside the log
// daemon's own directory, which that daemon's user owns and gives itself whole at each start (A-1962).
const defaultLegalDir, oldLegalDir = "/var/log/flintwall-dhcp", "/var/log/flintwall/dhcp"

// moveForensic moves the forensic log files a box kept in the old directory to the new one, once:
// they are a record some jurisdictions ask to be kept. Only regular files of the forensic log's
// names move; a rename moves a link itself, never what it names.
func moveForensic(from, to string, log *slog.Logger) {
	files, _ := filepath.Glob(filepath.Join(from, "dhcp[46]-forensic.*"))
	if len(files) == 0 {
		return
	}
	if err := os.MkdirAll(to, 0o750); err != nil {
		log.Error("the forensic log files can't be moved", "from", from, "to", to, "error", err)
		return
	}
	moved := 0
	for _, f := range files {
		if fi, err := os.Lstat(f); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if err := os.Rename(f, filepath.Join(to, filepath.Base(f))); err != nil {
			log.Error("a forensic log file can't be moved", "file", f, "to", to, "error", err)
			continue
		}
		moved++
	}
	log.Warn("the DHCP forensic log moved", "from", from, "to", to, "files", moved, "topic", "dhcp")
}

// newDHCPServer builds the DHCP servers' subsystem and the relays'.
func newDHCPServer(root string, o dhcpOptions, log *slog.Logger, rt *wan.Runtime) (*dhcpd.Subsystem, *relay.Subsystem, error) {
	if o.legalDir == defaultLegalDir {
		moveForensic(oldLegalDir, defaultLegalDir, log)
	}
	srv, err := dhcpd.New(dhcpd.Options{
		Paths: kea.Paths{HooksDir: o.hooksDir, RunDir: o.runDir, DataDir: o.dataDir, LegalDir: o.legalDir,
			HookScript4: filepath.Join(o.runDir, "lease-hook4"), HookScript6: filepath.Join(o.runDir, "lease-hook6")},
		Kea4: o.kea4, Kea6: o.kea6, LFC: o.lfc, User: o.user, Hook: o.hook, HookSocket: o.hookSocket,
		StateDir: filepath.Join(root, "dhcp"), Log: log,
		// A delegate-pool that's a delegated /ipv6/pool is what the WAN runtime has now. A static
		// pool is the config's own, which the compiler reads, and a delegation that has run out
		// delegates nothing. One with no end is still capped by RFC 9096.
		Pools: func(c *schema.Config, name string) (netip.Prefix, time.Duration, time.Duration, bool) {
			if rt == nil {
				return netip.Prefix{}, 0, 0, false
			}
			p, ok := rt.Pools(c)[name]
			if !ok || !p.Has() || !p.Dynamic {
				return netip.Prefix{}, 0, 0, false
			}
			now := rt.Now()
			pref, valid := pool.Left(p.Preferred, now), pool.Left(p.Valid, now)
			if valid == 0 {
				return netip.Prefix{}, 0, 0, false
			}
			forever := func(d time.Duration) time.Duration {
				if d < 0 {
					return math.MaxInt64
				}
				return d
			}
			return p.Prefix, forever(pref), forever(valid), true
		},
	})
	if err != nil {
		return nil, nil, err
	}
	return srv, relay.New(relay.Options{Log: log, StateDir: filepath.Join(root, "relay")}), nil
}

// runDHCPServer is what the DHCP servers and relays do outside a commit.
func runDHCPServer(ctx context.Context, e *commit.Engine, srv *dhcpd.Subsystem, rel *relay.Subsystem, firewall *fw.Firewall) {
	if firewall != nil {
		srv.SetAliases(firewall.Aliases)
	}
	srv.SetPublish(e.Publish)
	env := e.ActionEnv(commit.Actor{User: "root", Via: "system"})
	go rel.Run(ctx, env)
	srv.Run(ctx, env)
}
