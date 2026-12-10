package dns

import (
	"context"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// noteRendered keeps what the running config made of the servers WAN clients learned, for status and
// the view. It's set from Apply and Verify, which see only what's applied, never a candidate's
// preview.
func (s *Subsystem) noteRendered(r Rendered) {
	dyn := make([]DynServer, 0, len(r.Dynamic))
	for _, u := range r.Dynamic {
		dyn = append(dyn, u.DynServer)
	}
	s.mu.Lock()
	s.dyn, s.uses = dyn, r.Dynamic
	s.applied = r
	s.names = r.Names
	s.mu.Unlock()
}

// dynamic is what WAN clients learned, as the running config last saw it.
func (s *Subsystem) dynamic() []DynServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dyn
}

// dynamicStatus is /ip/dns's dynamic-servers.
func (s *Subsystem) dynamicStatus() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	for _, u := range s.uses {
		line := u.Server.String() + " from " + u.Owner
		if u.InUse {
			line += ", in use"
		} else {
			line += ", not used: " + u.Reason
		}
		out = append(out, line)
	}
	return out
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string { return []string{dnss.DynamicServerPath} }

// View implements recon.ViewSource: each server a WAN client learned, naming the client.
func (s *Subsystem) View(_ context.Context, path string, _ map[string]string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]any{}
	for _, u := range s.uses {
		out = append(out, map[string]any{"id": u.ID, "address": u.Server.String(), "interface": u.Iface, "exclusive": u.Exclusive,
			"owner": u.Owner, "in-use": u.InUse, "reason": u.Reason})
	}
	return out, nil
}
