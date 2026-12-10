//go:build !linux

package api

import (
	"net"
	"net/http"
	"os/user"

	"flintwall.org/flintwall/internal/commit"
)

// PeerIdentity treats a local client as the user running the daemon. Other systems
// have no peer credentials here, and only development runs on them: the appliance is
// Linux, where the kernel says who connected.
func PeerIdentity(*http.Request) (commit.Actor, error) {
	name := "local"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	return commit.Actor{User: name, Via: "api", Perms: commit.AllPerms()}, nil
}

// connOwner has no peer credentials off Linux: every connection counts to the total only.
func connOwner(net.Conn) (int, bool) { return 0, false }
