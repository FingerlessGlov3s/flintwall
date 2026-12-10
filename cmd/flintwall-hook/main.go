// Command flintwall-hook is the one hook every supervised WAN daemon runs: pppd's ip-up,
// ipv6-up and the rest, and dhcpcd's script. It forwards its arguments and environment to
// the core over a Unix socket, waits a moment for the core to take it, and exits 0, so a
// daemon is never held up or stopped by the core being away. It holds no logic: what each
// event means is the core's business (interfaces-vpn-ppp.md, services.md).
package main

import (
	"fmt"
	"os"

	"flintwall.org/flintwall/internal/wan/hook"
)

func main() {
	if err := hook.Send(hook.SocketFromEnv(), hook.FromProcess()); err != nil {
		// The core reconciles from what the daemon still has when it's back, so this is
		// worth a line in the daemon's log and nothing more.
		fmt.Fprintln(os.Stderr, "flintwall-hook:", err)
	}
}
