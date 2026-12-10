package main

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/mcp"
	"flintwall.org/flintwall/internal/recon/certificate"
	"flintwall.org/flintwall/internal/recon/sshd"
	webrecon "flintwall.org/flintwall/internal/recon/web"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// webOptions are the web and API services' process: where its socket, files and program are, and
// the account it runs as (A-1531).
type webOptions struct {
	sock, dir, binary, user string
}

func (w webOptions) ids() (uid, gid int, err error) {
	u, g, ok := strings.Cut(w.user, ":")
	if !ok {
		return 0, 0, fmt.Errorf("--web-user %q isn't uid:gid", w.user)
	}
	if uid, err = strconv.Atoi(u); err != nil {
		return 0, 0, fmt.Errorf("--web-user %q isn't uid:gid", w.user)
	}
	if gid, err = strconv.Atoi(g); err != nil {
		return 0, 0, fmt.Errorf("--web-user %q isn't uid:gid", w.user)
	}
	return uid, gid, nil
}

func (w webOptions) subsystem(secrets *store.Secrets, log *slog.Logger, sessions func() int, aliasPrefixes func(c *schema.Config, name string) []string) (*webrecon.Subsystem, error) {
	uid, gid, err := w.ids()
	if err != nil {
		return nil, err
	}
	return webrecon.New(webrecon.Options{Dir: w.dir, Binary: w.binary, Sock: w.sock, UID: uid, GID: gid, Secrets: secrets, Log: log,
		InterfaceAddrs: sshd.KernelAddrs, LinkLocalAddrs: sshd.KernelLinkLocal, HasAddr: sshd.CanBind, Sessions: sessions, AliasPrefixes: aliasPrefixes}), nil
}

// socket is the daemon's web socket, or nil with none configured.
func (w webOptions) socket(cert func() *certificate.Subsystem, sub func() *webrecon.Subsystem, log *slog.Logger) *daemon.WebSocket {
	if w.sock == "" {
		return nil
	}
	uid, gid, err := w.ids()
	if err != nil {
		return nil
	}
	return &daemon.WebSocket{Path: w.sock, GID: gid, Options: func(e *commit.Engine, srv *api.Server) api.WebOptions {
		o := api.WebOptions{UID: uid}
		// The API's bearer tokens: with no engine there is nothing to check one against, and the
		// API refuses every token (fail closed). A refusal is counted and delayed by the engine.
		if e != nil {
			o.Bearer = func(token string, src netip.Addr, local string) (commit.Actor, bool) {
				a, err := e.TokenActor(token, src.String(), local)
				return a, err == nil
			}
			// The MCP endpoint, which flintwall-web reaches only when the API service's mcp setting is on
			// (A-5601). Its confirmation key is made here, in memory, and dies with the process (A-5606).
			if srv != nil {
				if m, err := mcp.New(srv, mcp.Options{Build: e.Build(), Logf: func(f string, a ...any) { log.Error(fmt.Sprintf(f, a...)) }}); err != nil {
					log.Error("the MCP endpoint", "error", err)
				} else {
					o.MCP = m.Serve
				}
			}
		}
		if c := cert(); c != nil {
			o.Challenge = c.ChallengeResponse
		}
		if s := sub(); s != nil {
			o.OnReport = s.Report
			// The api service's count of requests refused for the per-token request rate (A-5711).
			if e != nil {
				s.SetTokenRateLimited(e.TokenRateLimited)
			}
		}
		return o
	}}
}
