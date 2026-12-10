package web_test

import (
	"context"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// tuiStandIn is the DHCP server's lease history for the browser tour's T-UI-6 part (ui/e2e/tui.mjs): rows whose
// host names are what a hostile client on the LAN can send, markup, a script, a direction override and zero-width
// characters, as the server records them. The page must show each as text, run nothing and make no element.
type tuiStandIn struct{}

// hostileNames are host names a DHCP client chose, written as escapes so the source shows them (A-4252).
var hostileNames = []string{
	`<img src=x onerror=window.__tuiRan=3>`,
	`<script>window.__tuiRan=4</script>`,
	"‮exe.png-live‬",
	"evil-​gnp.exe",
	"<b>bold</b>⁦x⁩",
}

func tuiTourObjects() []*schema.Object { return []*schema.Object{&dhcpsrv.History} }

func (tuiStandIn) Name() string                                      { return "tui-tour" }
func (tuiStandIn) DependsOn() []string                               { return nil }
func (tuiStandIn) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (tuiStandIn) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (tuiStandIn) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (tuiStandIn) Check(context.Context, []recon.Op) error           { return nil }
func (tuiStandIn) Apply(context.Context, []recon.Op) error           { return nil }
func (tuiStandIn) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (tuiStandIn) ViewPaths() []string                               { return []string{dhcpsrv.HistoryPath} }

func (tuiStandIn) View(_ context.Context, path string, _ map[string]string) ([]map[string]any, error) {
	var out []map[string]any
	addrs := []string{"192.0.2.101", "2001:db8:42::101", "192.0.2.102", "2001:db8:42::102", "192.0.2.103"}
	for i, h := range hostileNames {
		out = append(out, map[string]any{"address": addrs[i], "mac-address": "02:00:5e:00:53:1" + string(rune('0'+i)), "host-name": h, "client-id": h,
			"server": "lan", "start": "2026-11-29T10:00:00Z", "end": "", "end-reason": "", "renewals": i})
	}
	return out, nil
}
