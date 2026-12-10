package main

import (
	"context"
	"flag"
	"log/slog"
	"path/filepath"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/dhcp"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/wan"
)

// The DHCP clients' own options.
var (
	dhcpcdBin = flag.String("dhcpcd", "/sbin/dhcpcd", "the dhcpcd program, for /ip/dhcp-client and /ipv6/dhcp-client")
	dhcpcdDB  = flag.String("dhcpcd-db", "/var/lib/dhcpcd", "dhcpcd's own directory, where it keeps its DUID and leases. On the state dataset")
	dhcpcdRun = flag.String("dhcpcd-run-dir", "/run/dhcpcd", "where dhcpcd keeps its own pid files and control sockets, which are cleared when a killed dhcpcd leaves them")
	dhcpSub   *dhcp.Subsystem
	// dhcpSecrets is the secret store, for a client's authentication key.
	dhcpSecrets interface {
		Get(ref string) ([]byte, error)
	}
)

// newDHCP makes the DHCP clients' subsystem.
func newDHCP(rt *wan.Runtime, root string, o wanOptions, kernel *netdev.Kernel, log *slog.Logger) (recon.Subsystem, error) {
	opts := dhcp.Options{Root: root, Dhcpcd: *dhcpcdBin, DBDir: *dhcpcdDB, OwnRunDir: *dhcpcdRun, Log: log, Secrets: dhcpSecrets,
		Paths: dhcp.Paths{Hook: o.hook, HookSocket: o.hookSocket, RunDir: filepath.Join(o.runDir, "dhcpcd")}}
	// A delegation is checked against every prefix the kernel holds, from any source.
	if kernel != nil {
		opts.Kernel = func() ([]dhcp.KernelPrefix, error) {
			held, err := kernel.HeldPrefixes6()
			out := make([]dhcp.KernelPrefix, 0, len(held))
			for _, h := range held {
				out = append(out, dhcp.KernelPrefix{Prefix: h.Prefix, Iface: h.Iface, Origin: h.Origin, Unreach: h.Unreach})
			}
			return out, err
		}
	}
	// A phone no tether row has is not the interface of a client row that names it.
	if kernel != nil {
		opts.Unclaimed = kernel.UnclaimedTether
	}
	s, err := dhcp.New(rt, opts)
	if err != nil {
		return nil, err
	}
	// Option 26 is taken only inside what the kernel will take for the interface.
	if kernel != nil {
		s.Clients.SetLinkLimits(kernel.LinkMTUs)
	}
	dhcpSub = s
	return s, nil
}

// runDHCP follows the clients' timers and logs.
func runDHCP(ctx context.Context) {
	if dhcpSub != nil {
		dhcpSub.Run(ctx)
	}
}
