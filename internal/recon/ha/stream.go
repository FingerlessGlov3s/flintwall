package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/ha/replica"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// The runtime stream's classes (settings/ha.md, runtime-state-sync). An addon's come by its
// manifest, at M9.
const (
	ClassLease4   = "dhcp4-lease"
	ClassLease6   = "dhcp6-lease"
	ClassWANLease = "wan-lease"
	ClassAlias    = "alias-entry"
)

// Stream is the runtime stream, as the adapters use it: replica.Runtime.
type Stream interface {
	Put(class, key string, value []byte, expires time.Time)
	Remove(class, key string)
	Handle(class string, s replica.Sink)
	Held(class string) []replica.Entry
}

// WANLeases is the DHCP clients' lease files (A-394).
type WANLeases interface {
	WANLease(iface string, fam int) ([]byte, time.Time, bool)
	PutWANLease(iface string, fam int, data []byte, at time.Time) (bool, error)
	RemoveWANLease(iface string, fam int) error
}

// streamEvery is how often the adapters that read rather than hear look: the WAN's lease files and
// the dynamic sets rules add to.
const streamEvery = 5 * time.Second

// SetStream gives the subsystem the runtime stream, with the DHCP clients' lease files and nft for
// the alias entries rules add. Any may be nil or empty, which leaves that class out.
func (s *Subsystem) SetStream(st Stream, wan WANLeases, nft string) {
	s.mu.Lock()
	s.stream, s.wan, s.nft = st, wan, nft
	s.mu.Unlock()
	if st == nil {
		return
	}
	if wan != nil {
		st.Handle(ClassWANLease, wanSink{s})
	}
	if nft != "" {
		st.Handle(ClassAlias, aliasSink{s})
	}
}

// Publish puts a local change on the stream, while this box is active: what a standby has is what
// the active sent it, and its own, such as the leases its stopped Kea drops from the table, would
// undo that.
func (s *Subsystem) Publish(class, key string, value []byte, expires time.Time, removed bool) {
	s.mu.Lock()
	st := s.stream
	s.mu.Unlock()
	if st == nil || s.Role() != "active" {
		return
	}
	if removed {
		st.Remove(class, key)
		return
	}
	st.Put(class, key, value, expires)
}

// Held is what the peer sent for a class, live entries' values only, for a takeover to write in.
// Nothing off a pair.
func (s *Subsystem) Held(class string) [][]byte {
	s.mu.Lock()
	st := s.stream
	s.mu.Unlock()
	if st == nil || s.Role() == "" {
		return nil
	}
	var out [][]byte
	for _, e := range st.Held(class) {
		out = append(out, e.Value)
	}
	return out
}

// pollStream runs the adapters that read, at most every streamEvery.
func (s *Subsystem) pollStream(ctx context.Context) {
	now := s.o.Now()
	s.mu.Lock()
	st, wan, nft := s.stream, s.wan, s.nft
	// With no pair configured (no instance and no sync peer) there is no peer to send the dynamic sets to
	// and none whose entries to put back, so they are not listed every 5 s for nothing (A-4603).
	if s.cfg.Instances == nil && s.cfg.SyncPeer == "" {
		nft = ""
	}
	due := st != nil && now.Sub(s.streamAt) >= streamEvery
	if due {
		s.streamAt = now
	}
	s.mu.Unlock()
	if !due {
		return
	}
	active := s.Role() == "active"
	if wan != nil {
		s.pollWAN(st, wan, active)
	}
	if nft != "" && s.o.Exec != nil {
		s.pollAliases(ctx, st, nft, active, now)
	}
}

// wanValue is a DHCP client's lease on the stream.
type wanValue struct {
	Iface  string    `json:"interface"`
	Family int       `json:"family"`
	At     time.Time `json:"at"`
	Data   []byte    `json:"data"`
}

// wanClients are the DHCP clients on the active-only list, by their stream key: only theirs
// replicate, as a client that runs on both boxes has a lease of its own on each.
func (s *Subsystem) wanClients() map[string]wanValue {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]wanValue{}
	for _, en := range s.active {
		path, name, ok := schemaha.SplitActiveOnly(en)
		if !ok {
			continue
		}
		switch path {
		case "/ip/dhcp-client":
			out["4/"+name] = wanValue{Iface: name, Family: 4}
		case "/ipv6/dhcp-client":
			out["6/"+name] = wanValue{Iface: name, Family: 6}
		}
	}
	return out
}

// pollWAN sends each active-only DHCP client's lease file when it changes, and its removal.
func (s *Subsystem) pollWAN(st Stream, wan WANLeases, active bool) {
	if !active {
		s.mu.Lock()
		s.wanSent = nil
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	sent := s.wanSent
	s.mu.Unlock()
	now := map[string]wanValue{}
	for key, c := range s.wanClients() {
		data, at, ok := wan.WANLease(c.Iface, c.Family)
		if !ok {
			continue
		}
		c.Data, c.At = data, at.UTC()
		now[key] = c
		if p, had := sent[key]; had && p.At.Equal(c.At) && bytes.Equal(p.Data, c.Data) {
			continue
		}
		if b, err := json.Marshal(c); err == nil {
			st.Put(ClassWANLease, key, b, time.Time{})
		}
	}
	for key := range sent {
		if _, ok := now[key]; !ok {
			st.Remove(ClassWANLease, key)
		}
	}
	s.mu.Lock()
	s.wanSent = now
	s.mu.Unlock()
}

// wanSink writes the peer's DHCP client leases as dhcpcd's files, for active-only clients only: a
// key for anything else is refused, so the peer can't name a file of its choosing.
type wanSink struct{ s *Subsystem }

func (w wanSink) client(key string) (wanValue, error) {
	c, ok := w.s.wanClients()[key]
	if !ok {
		return c, fmt.Errorf("wan-lease %q isn't an active-only DHCP client here", key)
	}
	return c, nil
}

func (w wanSink) Put(_ context.Context, e replica.Entry) error {
	c, err := w.client(e.Key)
	if err != nil {
		return err
	}
	var v wanValue
	if err := json.Unmarshal(e.Value, &v); err != nil {
		return fmt.Errorf("wan-lease %s: %w", e.Key, err)
	}
	w.s.mu.Lock()
	wan := w.s.wan
	w.s.mu.Unlock()
	_, err = wan.PutWANLease(c.Iface, c.Family, v.Data, v.At)
	return err
}

func (w wanSink) Delete(_ context.Context, e replica.Entry) error {
	c, err := w.client(e.Key)
	if err != nil {
		return err
	}
	w.s.mu.Lock()
	wan := w.s.wan
	w.s.mu.Unlock()
	return wan.RemoveWANLease(c.Iface, c.Family)
}

// dynSetName is a set a rule adds to (the firewall's ld_<alias>_v4 and _v6).
var dynSetName = regexp.MustCompile(`^ld_[A-Za-z0-9_.-]+_v[46]$`)

// aliasKey is an alias entry's key on the stream, its set and address, checked: what the peer sends
// goes to nft, so nothing else gets through.
func aliasKey(key string) (set string, addr netip.Addr, err error) {
	set, a, ok := strings.Cut(key, "|")
	if !ok || !dynSetName.MatchString(set) {
		return "", netip.Addr{}, fmt.Errorf("alias-entry %q isn't a set rules add to", key)
	}
	addr, err = netip.ParseAddr(a)
	if err != nil || addr.Zone() != "" || addr.Is4() != strings.HasSuffix(set, "_v4") {
		return "", netip.Addr{}, fmt.Errorf("alias-entry %q: not an address of the set's family", key)
	}
	return set, addr, nil
}

// pollAliases reads the sets rules add to. On the active each new entry, or one whose timeout was
// refreshed, is sent with its expiry, and one that's gone is removed. On the standby each entry the
// peer sent that the kernel doesn't have is added again, as a full reload of the firewall empties
// the sets (A-653).
func (s *Subsystem) pollAliases(ctx context.Context, st Stream, nft string, active bool, now time.Time) {
	kernel, err := s.readDynSets(ctx, nft, now)
	if err != nil {
		s.o.Log.Warn("ha: the sets rules add to can't be read", "err", err)
		return
	}
	if !active {
		s.mu.Lock()
		s.aliasSent = nil
		s.mu.Unlock()
		var missing []replica.Entry
		for _, e := range st.Held(ClassAlias) {
			if _, ok := kernel[e.Key]; !ok {
				missing = append(missing, e)
			}
		}
		// One nft call for each set and chunk, not one for each entry: this runs in the poll.
		if err := s.addAliases(ctx, nft, missing, now); err != nil {
			s.o.Log.Warn("ha: alias entries from the peer can't be added", "err", err)
		}
		return
	}
	s.mu.Lock()
	sent := s.aliasSent
	s.mu.Unlock()
	for k, exp := range kernel {
		if prev, ok := sent[k]; ok && absDur(prev.Sub(exp)) <= 2*time.Second {
			continue
		}
		st.Put(ClassAlias, k, nil, exp)
	}
	for k := range sent {
		if _, ok := kernel[k]; !ok {
			st.Remove(ClassAlias, k)
		}
	}
	s.mu.Lock()
	s.aliasSent = kernel
	s.mu.Unlock()
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// readDynSets reads every set rules add to in the firewall's table: each entry's key and when it
// expires, zero for none.
func (s *Subsystem) readDynSets(ctx context.Context, nft string, now time.Time) (map[string]time.Time, error) {
	out, err := s.o.Exec(ctx, nft, "-j", "list", "sets", "inet")
	if err != nil {
		return nil, fmt.Errorf("nft list sets: %v: %s", err, strings.TrimSpace(out))
	}
	sets, err := parseNftSets(out)
	if err != nil {
		return nil, err
	}
	entries := map[string]time.Time{}
	var names []string
	for _, st := range sets {
		if st.Table == "flintwall" && dynSetName.MatchString(st.Name) {
			names = append(names, st.Name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		o, err := s.o.Exec(ctx, nft, "-j", "list", "set", "inet", "flintwall", name)
		if err != nil {
			return nil, fmt.Errorf("nft list set %s: %v: %s", name, err, strings.TrimSpace(o))
		}
		sets, err := parseNftSets(o)
		if err != nil {
			return nil, err
		}
		for _, st := range sets {
			for _, el := range st.Elems {
				var exp time.Time
				if el.Expires > 0 {
					exp = now.Add(time.Duration(el.Expires) * time.Second)
				}
				entries[name+"|"+el.Val] = exp
			}
		}
	}
	return entries, nil
}

// nftSet is a set in nft's JSON listing.
type nftSet struct {
	Table string
	Name  string
	Elems []nftElem
}

type nftElem struct {
	Val     string
	Expires int64 // seconds left, 0 for none
}

// parseNftSets reads `nft -j list set(s)`: each element a plain value, or an object with its
// timeout and what's left of it.
func parseNftSets(text string) ([]nftSet, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("nft's JSON: %w", err)
	}
	var out []nftSet
	for _, obj := range doc.Nftables {
		raw, ok := obj["set"]
		if !ok {
			continue
		}
		var st struct {
			Table string            `json:"table"`
			Name  string            `json:"name"`
			Elem  []json.RawMessage `json:"elem"`
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
		set := nftSet{Table: st.Table, Name: st.Name}
		for _, el := range st.Elem {
			var v string
			if json.Unmarshal(el, &v) == nil {
				set.Elems = append(set.Elems, nftElem{Val: v})
				continue
			}
			var o struct {
				Elem struct {
					Val     json.RawMessage `json:"val"`
					Expires int64           `json:"expires"`
				} `json:"elem"`
			}
			if json.Unmarshal(el, &o) != nil || json.Unmarshal(o.Elem.Val, &v) != nil {
				continue // not an address: no set rules add to holds one
			}
			set.Elems = append(set.Elems, nftElem{Val: v, Expires: o.Elem.Expires})
		}
		out = append(out, set)
	}
	return out, nil
}

// addAlias adds an entry the peer sent, with what's left of its timeout.
func (s *Subsystem) addAlias(ctx context.Context, nft string, e replica.Entry, now time.Time) error {
	set, addr, err := aliasKey(e.Key)
	if err != nil {
		return err
	}
	el := addr.String()
	if !e.Expires.IsZero() {
		left := e.Expires.Sub(now).Truncate(time.Second)
		if left < time.Second {
			return nil // gone by now
		}
		el += " timeout " + strconv.FormatInt(int64(left/time.Second), 10) + "s"
	}
	cmd := fmt.Sprintf("add element inet flintwall %s { %s }", set, el)
	if out, err := s.o.Exec(ctx, nft, cmd); err != nil {
		return fmt.Errorf("nft %s: %v: %s", cmd, err, strings.TrimSpace(out))
	}
	return nil
}

// aliasChunk is how many elements go in one nft command: a flood of entries is a few calls, and a
// command's length stays far under the limit on arguments.
const aliasChunk = 512

// addAliases adds entries the peer sent, one nft command for each set and chunk of aliasChunk. An entry
// that is not valid, or already past its end, is skipped and reported, and the rest go in.
func (s *Subsystem) addAliases(ctx context.Context, nft string, es []replica.Entry, now time.Time) error {
	bySet := map[string][]string{}
	var sets []string
	var errs []error
	for _, e := range es {
		set, addr, err := aliasKey(e.Key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		el := addr.String()
		if !e.Expires.IsZero() {
			left := e.Expires.Sub(now).Truncate(time.Second)
			if left < time.Second {
				continue // gone by now
			}
			el += " timeout " + strconv.FormatInt(int64(left/time.Second), 10) + "s"
		}
		if _, ok := bySet[set]; !ok {
			sets = append(sets, set)
		}
		bySet[set] = append(bySet[set], el)
	}
	sort.Strings(sets)
	for _, set := range sets {
		els := bySet[set]
		for len(els) > 0 {
			n := min(len(els), aliasChunk)
			cmd := fmt.Sprintf("add element inet flintwall %s { %s }", set, strings.Join(els[:n], ", "))
			els = els[n:]
			if out, err := s.o.Exec(ctx, nft, cmd); err != nil {
				errs = append(errs, fmt.Errorf("nft %s: %v: %s", cmd, err, strings.TrimSpace(out)))
			}
		}
	}
	return errors.Join(errs...)
}

// aliasSink puts the peer's alias entries into this box's sets.
type aliasSink struct{ s *Subsystem }

func (a aliasSink) nft() (string, error) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if a.s.nft == "" || a.s.o.Exec == nil {
		return "", errors.New("no nft")
	}
	return a.s.nft, nil
}

func (a aliasSink) Put(ctx context.Context, e replica.Entry) error {
	nft, err := a.nft()
	if err != nil {
		return err
	}
	return a.s.addAlias(ctx, nft, e, a.s.o.Now())
}

// PutAll adds a run of entries in a few nft commands (replica.BatchSink).
func (a aliasSink) PutAll(ctx context.Context, es []replica.Entry) error {
	nft, err := a.nft()
	if err != nil {
		return err
	}
	return a.s.addAliases(ctx, nft, es, a.s.o.Now())
}

// DeleteAll removes a run of entries. destroy ignores an element that isn't there, as the peer's
// removal and this box's own expiry race; where it isn't understood, each is deleted on its own.
func (a aliasSink) DeleteAll(ctx context.Context, es []replica.Entry) error {
	nft, err := a.nft()
	if err != nil {
		return err
	}
	bySet := map[string][]string{}
	var sets []string
	var errs []error
	for _, e := range es {
		set, addr, err := aliasKey(e.Key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, ok := bySet[set]; !ok {
			sets = append(sets, set)
		}
		bySet[set] = append(bySet[set], addr.String())
	}
	sort.Strings(sets)
	for _, set := range sets {
		els := bySet[set]
		for len(els) > 0 {
			n := min(len(els), aliasChunk)
			chunk := els[:n]
			els = els[n:]
			cmd := fmt.Sprintf("destroy element inet flintwall %s { %s }", set, strings.Join(chunk, ", "))
			if out, err := a.s.o.Exec(ctx, nft, cmd); err != nil {
				if !strings.Contains(out+err.Error(), "syntax error") {
					errs = append(errs, fmt.Errorf("nft %s: %v: %s", cmd, err, strings.TrimSpace(out)))
					continue
				}
				for _, el := range chunk {
					if err := a.Delete(ctx, replica.Entry{Class: ClassAlias, Key: set + "|" + el}); err != nil {
						errs = append(errs, fmt.Errorf("%v (after %s: %s)", err, cmd, strings.TrimSpace(out)))
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

func (a aliasSink) Delete(ctx context.Context, e replica.Entry) error {
	nft, err := a.nft()
	if err != nil {
		return err
	}
	set, addr, err := aliasKey(e.Key)
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf("delete element inet flintwall %s { %s }", set, addr)
	if out, err := a.s.o.Exec(ctx, nft, cmd); err != nil && !strings.Contains(out, "No such file") && !strings.Contains(out, "does not exist") {
		return fmt.Errorf("nft %s: %v: %s", cmd, err, strings.TrimSpace(out))
	}
	return nil
}
