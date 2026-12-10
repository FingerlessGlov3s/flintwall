package netdev

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipcfg"
)

// The kernel combines conf/all and conf/<if> in its own ways (ip-sysctl; the
// IN_DEV_* macros). These functions are written from that, apart from the code under test:
// what an interface really does for a pair of values.
//
// IPv4 accept_redirects: both on when the interface forwards, either when it doesn't.
func kernelAcceptsRedirects(all, ifv string, forwards bool) bool {
	if forwards {
		return all == "1" && ifv == "1"
	}
	return all == "1" || ifv == "1"
}

// IPv4 accept_source_route: both must be on.
func kernelAcceptsSourceRoute4(all, ifv string) bool { return all == "1" && ifv == "1" }

// IPv6 accept_source_route: a negative value on either side refuses; otherwise the
// interface's own positive value accepts.
func kernelAcceptsSourceRoute6(all, ifv string) bool { return all != "-1" && ifv == "1" }

func TestConfAllIsNeutralForTheCombinedSettings(t *testing.T) {
	for _, fwd := range []bool{true, false} {
		for _, gRedir := range []bool{true, false} {
			for _, gSrc := range []bool{true, false} {
				for _, rowRedir := range []string{"inherit", "yes", "no"} {
					for _, rowSrc := range []string{"inherit", "no"} {
						name := fmt.Sprintf("forward=%v/redirects=%v/srcroute=%v/row=%s,%s", fwd, gRedir, gSrc, rowRedir, rowSrc)
						e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
							b.Put(ipcfg.Settings.Path, row(t, o[ipcfg.Settings.Path], schema.SingletonID, map[string]any{
								"forward": fwd, "accept-redirects": gRedir, "accept-source-route": gSrc}))
							b.Put(ipcfg.Settings6.Path, row(t, o[ipcfg.Settings6.Path], schema.SingletonID, map[string]any{
								"forward": fwd, "accept-redirects": gRedir, "accept-source-route": gSrc}))
							b.Put(ipcfg.SettingsInterface.Path, row(t, o[ipcfg.SettingsInterface.Path], "01J0000000000000000000000A", map[string]any{
								"interface": "eth0", "accept-redirects": rowRedir, "accept-source-route": rowSrc}))
							b.Put(ipcfg.SettingsInterface6.Path, row(t, o[ipcfg.SettingsInterface6.Path], "01J0000000000000000000000B", map[string]any{
								"interface": "eth0", "accept-redirects": rowRedir, "accept-source-route": rowSrc}))
						})
						d := sysctlDesired(e)
						all, ifv := d.Global, d.Rows["eth0"]
						// What the row means, worked out from the config alone.
						wantRedir := gRedir
						switch rowRedir {
						case "yes":
							wantRedir = true
						case "no":
							wantRedir = false
						}
						wantSrc := gSrc && rowSrc == "inherit"
						if got := kernelAcceptsRedirects(all["ipv4/conf/all/accept_redirects"], ifv["ipv4/conf/%s/accept_redirects"], fwd); got != wantRedir {
							t.Errorf("%s: IPv4 redirects accepted %v, the row means %v (all=%q if=%q)", name, got, wantRedir, all["ipv4/conf/all/accept_redirects"], ifv["ipv4/conf/%s/accept_redirects"])
						}
						if got := kernelAcceptsSourceRoute4(all["ipv4/conf/all/accept_source_route"], ifv["ipv4/conf/%s/accept_source_route"]); got != wantSrc {
							t.Errorf("%s: IPv4 source route accepted %v, the row means %v", name, got, wantSrc)
						}
						if got := kernelAcceptsSourceRoute6(all["ipv6/conf/all/accept_source_route"], ifv["ipv6/conf/%s/accept_source_route"]); got != wantSrc {
							t.Errorf("%s: IPv6 source route accepted %v, the row means %v", name, got, wantSrc)
						}
					}
				}
			}
		}
	}
}

// Fail closed: with nothing set, source routes are refused in both families, as they were.
func TestSourceRouteStaysRefusedByDefault(t *testing.T) {
	e := effective(t, func(*schema.Builder, map[string]*schema.Object) {})
	d := sysctlDesired(e)
	if d.Global["ipv4/conf/all/accept_source_route"] != "0" || d.Global["ipv6/conf/all/accept_source_route"] != "-1" {
		t.Errorf("globals %q, %q", d.Global["ipv4/conf/all/accept_source_route"], d.Global["ipv6/conf/all/accept_source_route"])
	}
	if d.Default["ipv4/conf/%s/accept_source_route"] != "0" || d.Default["ipv6/conf/%s/accept_source_route"] != "-1" {
		t.Errorf("defaults %v", d.Default)
	}
}

// The ports the box's own services and enabled tunnels listen on, when inside the client
// range, are reserved beside the operator's list, so the kernel's pick of a free port never gives
// one away. Expected from the config, not from the code: 51820 is in the default range, 5000 is
// not; a disabled tunnel's port is not held; the operator's own list stays. The box with no
// tunnel is the control.
func TestListenPortsAreReserved(t *testing.T) {
	reserved := func(wg ...map[string]any) map[int]bool {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put(ipcfg.Settings.Path, row(t, o[ipcfg.Settings.Path], schema.SingletonID, map[string]any{"local-reserved-ports": []any{"9000-9002"}}))
			for i, w := range wg {
				b.Put("/interface/wireguard", row(t, o["/interface/wireguard"], fmt.Sprintf("01J00000000000000000000%03d", i), w))
			}
		})
		out := map[int]bool{}
		for _, part := range strings.Split(sysctlDesired(e).Global["ipv4/ip_local_reserved_ports"], ",") {
			lo, hi, isRange := strings.Cut(part, "-")
			a, _ := strconv.Atoi(lo)
			b := a
			if isRange {
				b, _ = strconv.Atoi(hi)
			}
			for p := a; p <= b && p > 0; p++ {
				out[p] = true
			}
		}
		return out
	}
	got := reserved(map[string]any{"name": "wg0", "listen-port": 51820}, map[string]any{"name": "wg1", "listen-port": 51821, "disabled": true},
		map[string]any{"name": "wg2", "listen-port": 5000})
	if !got[51820] {
		t.Error("an enabled tunnel's listen port in the client range is not reserved")
	}
	if got[51821] || got[5000] {
		t.Errorf("a disabled tunnel's port (%v) or one outside the range (%v) is reserved", got[51821], got[5000])
	}
	if !got[9000] || !got[9001] || !got[9002] {
		t.Error("the operator's own reserved ports were lost")
	}
	if reserved()[51820] {
		t.Error("the control: with no tunnel 51820 is reserved")
	}
}

// A tunnel left on the default listen-port (the word auto) is given its port by the allocator
// (51820 up), which is inside the default client range, so it is reserved too. Expected from the
// allocator's number, not from the code. Controls: a disabled tunnel on auto reserves nothing, and a
// tunnel the allocator has not numbered yet reserves nothing it cannot name.
func TestAutoListenPortIsReserved(t *testing.T) {
	const on, off = "01J00000000000000000000001", "01J00000000000000000000002"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/wireguard", row(t, o["/interface/wireguard"], on, map[string]any{"name": "wg0", "listen-port": "auto"}))
		b.Put("/interface/wireguard", row(t, o["/interface/wireguard"], off, map[string]any{"name": "wg1", "listen-port": "auto", "disabled": true}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolWGPort: {on: 51820, off: 51821}}
	got := sysctlDesired(e).Global["ipv4/ip_local_reserved_ports"]
	if !strings.Contains(got, "51820") {
		t.Errorf("an enabled tunnel on auto reserves nothing: %q", got)
	}
	if strings.Contains(got, "51821") {
		t.Errorf("a disabled tunnel's port is reserved: %q", got)
	}
}
