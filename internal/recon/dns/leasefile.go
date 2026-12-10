package dns

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"flintwall.org/flintwall/internal/recon/dhcpd"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// refreshLeases makes the lease records what the lease table and the neighbour table say now, with
// the running config. The records are a file the config includes, so a lease changing never changes
// the config: unbound reads the file again with fast_reload, which keeps its cache and its answers.
//
// The file is rewritten, and unbound reloaded, only when what it should say has changed, so a pass
// with nothing new disturbs nothing; a write or reload that failed is tried again on the next pass.
// The states status shows are set only once unbound holds them. It holds the lease lock throughout,
// as Check and Apply do, so it reads the config last applied and never reloads beside a commit.
func (s *Subsystem) refreshLeases(ctx context.Context, force bool) {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	s.mu.Lock()
	r := s.applied
	s.mu.Unlock()
	if r.eff == nil || !r.Enabled {
		return
	}
	lf := s.leaseFile(r.eff, r.declared(), true)
	s.logUnverified(lf.State.Unverified)
	if s.leaseOnDisk(lf.Text) && !force && !s.leaseStale {
		s.setNames(lf.State)
		return
	}
	if _, err := s.control(ctx, nil, "status"); err != nil {
		return
	}
	if err := writeAtomic(s.o.LeaseFile(), []byte(lf.Text)); err != nil {
		s.leaseStale = true
		s.warn("writing the lease records", err)
		return
	}
	out, err := s.control(ctx, nil, "fast_reload", "+v")
	if err != nil || !strings.Contains(out, "ok") {
		s.leaseStale = true
		s.warn("fast_reload for the lease records: "+strings.TrimSpace(out), err)
		return
	}
	s.leaseStale = false
	// fast_reload read every file, so what it took is the record now, or a commit's next pass would
	// reload again for records unbound already holds (A-951).
	if err := s.recordTaken(ctx, s.o.Paths); err != nil {
		s.warn("recording the lease records' reload", err)
	}
	s.setNames(lf.State)
	s.noted("fast_reload, lease records")
}

// logUnverified says once each DHCPv6 lease or registration refused its host's name (A-531).
func (s *Subsystem) logUnverified(list []string) {
	now := map[string]bool{}
	for _, u := range list {
		now[u] = true
		if !s.unverified[u] && s.o.Log != nil {
			s.o.Log.Warn("lease name refused", "detail", u)
		}
	}
	s.unverified = now
}

// declared are the zones the main config declares, which the lease records leave to it.
func (r Rendered) declared() []string {
	return append(append([]string(nil), r.Zones...), r.Declared...)
}

func (s *Subsystem) setNames(n NameState) {
	s.mu.Lock()
	s.names = n
	s.mu.Unlock()
}

func (s *Subsystem) warn(what string, err error) {
	if s.o.Log != nil {
		s.o.Log.Warn(what, "error", err)
	}
}

// leaseTick is how often the records are checked against the tables when nothing says they changed:
// an address reaching its hold time, a lease running out.
const leaseTick = 2 * time.Second

// conflictNamesShown is how many names an alarm lists: the names are chosen by the hosts, so the
// alarm is one for each network with a count and the first few, and the log has each.
const conflictNamesShown = 5

// leaseAlerts are the names refused for another's, one alarm for each network.
func (s *Subsystem) leaseAlerts() []recon.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []recon.Alert
	for net, list := range s.names.ConflictNets {
		sort.Strings(list)
		var names []string
		for _, c := range list[:min(len(list), conflictNamesShown)] {
			name, _, _ := strings.Cut(c, ": ")
			names = append(names, name)
		}
		detail := fmt.Sprintf("%d lease names are not registered because another holds them: %s", len(list), strings.Join(names, ", "))
		if len(list) > len(names) {
			detail += fmt.Sprintf(" and %d more", len(list)-len(names))
		}
		out = append(out, recon.Alert{Kind: "dns.lease-name.conflict:" + net, Detail: detail})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// LeaseName is a lease's name and state, for the DHCP side's status. A lease the registrar has not
// seen yet has none, even when the address had a state for an earlier binding: a new client at the
// address, or one binding again, waits for the next pass rather than showing the last one's.
// With the DNS server off, every lease is off: nothing is registered (A-530).
func (s *Subsystem) LeaseName(l dhcpd.Lease) (name, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.applied.Enabled {
		return "", "off"
	}
	if n, ok := s.names.Leases[keyOf(l.Family, l.Address)]; ok && n.Who == leaseWho(l) {
		return n.Name, n.State
	}
	return "", ""
}

func keyOf(family int, address string) string {
	if family == 6 {
		return "6/" + address
	}
	return "4/" + address
}

// NetworkNames are a network's registered names and conflicts.
func (s *Subsystem) NetworkNames(address string) (registered, conflicts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.applied.Enabled {
		return 0, 0
	}
	v := s.names.PerNet[address]
	return v[0], v[1]
}

// Reregister rebuilds the lease records from the tables now, whether or not they look changed.
func (s *Subsystem) Reregister(ctx context.Context) error {
	s.mu.Lock()
	on := s.applied.Enabled
	s.mu.Unlock()
	if !on {
		return errors.New("the DNS server is off (/ip/dns disabled=yes), so there are no lease records")
	}
	s.lfc.clear()
	s.refreshLeases(ctx, true)
	return nil
}

func shadowsOf(names NameState, id string) []string {
	if v := names.Shadows[id]; v != nil {
		return v
	}
	return []string{}
}
