package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"slices"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/recon/logging"
	"flintwall.org/flintwall/internal/recon/netdev"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// firewallOptions are the daemon's flags for the firewall.
type firewallOptions struct {
	nft, dbDir, dbURL string
	// addons gives the installed addons' uids and grants (A-336).
	addons func(*schema.Config) []nft.AddonNet
	// logging is flintwall-logd's side in the core, which owns the operator's log group when it's
	// there, and shipper sends the core's own lines to it.
	logging *logging.Subsystem
	shipper *logd.Shipper
	// connLogHelper is flintwall-connlog, the connection log (A-765, A-802), run as connLogUser, which
	// ships connection records to logd's socket connLogLogd itself.
	connLogHelper, connLogUser, connLogLogd string
}

// newFirewall builds the firewall on top of what netdev knows about pinned interfaces.
func newFirewall(root string, o firewallOptions, secrets *store.Secrets, kernel *netdev.Kernel, log *slog.Logger) (*fw.Firewall, []recon.Subsystem, error) {
	var recent func(context.Context, uint64, int) ([]map[string]any, error)
	if o.logging != nil {
		recent = o.logging.RecentFirewall
	}
	f, err := fw.New(fw.Options{
		Root: root, Nft: o.nft, DBDir: o.dbDir, DBURL: o.dbURL, Log: log, RecentLog: recent, Addons: o.addons,
		ConnLogHelper: o.connLogHelper, ConnLogUser: o.connLogUser, ConnLogLogd: o.connLogLogd,
		Return: func(e *schema.Effective) []nft.ReturnPin {
			var out []nft.ReturnPin
			for _, r := range kernel.ReturnSpecs(e) {
				// What belongs to this WAN besides its addresses, for the WAN guard (A-1751).
				owns := append(append(slices.Clone(r.Sources), r.Delegated...), r.Translated...)
				out = append(out, nft.ReturnPin{Iface: r.Iface, Slot: r.Slot, Route: r.Mark, Owns: owns})
			}
			return out
		},
	})
	if err != nil {
		return nil, nil, err
	}
	f.Aliases.SetSecrets(secrets)
	kernel.ReturnDropped = func(iface string) uint64 { return f.ReturnDropped(context.Background(), iface) }
	kernel.WANGuardDropped = func(iface string) uint64 { return f.WANGuardDropped(context.Background(), iface) }
	kernel.ServicePorts = f.Aliases.ServicePorts
	// The boot reads the helpers' load-time parameters from beside the first config (A-251).
	helpers := fw.NewHelpers()
	helpers.OptionsFile = filepath.Join(root, "bootstrap", "module-options")
	return f, []recon.Subsystem{f, fw.NewConntrack(f), helpers}, nil
}

// runFirewall is what the firewall does outside a commit.
func runFirewall(ctx context.Context, e *commit.Engine, f *fw.Firewall) {
	f.SetEnv(e.ActionEnv(commit.Actor{User: "root", Via: "system"}))
	f.Run(ctx)
}
