// Command flintwall-kea-hook is what Kea's run_script hook runs for each lease event: it forwards
// the hook point and Kea's environment to the core over a Unix socket, waits a moment for the core
// to take it, and exits 0, so Kea is never held up by the core being away. The core reads Kea's
// lease store again when it's back. It holds no logic of its own (services.md).
package main

import (
	"fmt"
	"os"

	"flintwall.org/flintwall/internal/recon/dhcpd"
)

func main() {
	socket := os.Getenv(dhcpd.EnvSocket)
	if socket == "" {
		socket = "/run/flintwall/kea-hook.sock"
	}
	if err := dhcpd.SendHook(socket, dhcpd.HookFromProcess()); err != nil {
		fmt.Fprintln(os.Stderr, "flintwall-kea-hook:", err)
	}
}
