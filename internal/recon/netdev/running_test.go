package netdev

import (
	"errors"
	"log/slog"
	"maps"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/iphone"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/wan"
)

// A-4004: the pairing watcher follows the tether rows of the running config alone. Desired
// for a candidate that removes the row, or adds one, between two builds of the running config leaves
// the watcher's rows as they were; the control is the same change built as the running config.
func TestTheWatcherFollowsTheRunningConfigsTetherRows(t *testing.T) {
	with := func(running bool, rows ...map[string]any) *schema.Effective {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			for i, f := range rows {
				b.Put(iface.USBTether.Path, row(t, o[iface.USBTether.Path], "01J0000000000000000000T00"+string(rune('A'+i)), f))
			}
		})
		e.Running = running
		return e
	}
	phone := map[string]any{"name": "tether0", "protocol": "iphone"}
	k := &Kernel{}
	s := &Links{k: k}
	kept := func() int {
		k.tetherMu.Lock()
		defer k.tetherMu.Unlock()
		return len(k.tetherRows)
	}
	if _, err := s.Desired(with(true, phone)); err != nil || kept() != 1 {
		t.Fatalf("the control: the running config's row is not kept (%v, %d)", err, kept())
	}
	for name, cand := range map[string]*schema.Effective{
		"a candidate without the row": with(false),
		"a candidate with another row": with(false, phone, map[string]any{"name": "tether1", "protocol": "iphone"}),
	} {
		if _, err := s.Desired(cand); err != nil {
			t.Fatal(err)
		}
		if kept() != 1 {
			t.Errorf("%s: the watcher's rows became the candidate's (%d)", name, kept())
		}
	}
	if _, err := s.Desired(with(true)); err != nil || kept() != 0 {
		t.Errorf("the control: the running config without the row still keeps %d", kept())
	}
}

// A-4004: a failed read of the links gives the watcher the phones it was given last, not
// none, so no answer is forgotten and the service is not stopped. The control: a read that finds no
// phone gives none.
func TestAFailedLinkReadKeepsTheWatchersPhones(t *testing.T) {
	k := &Kernel{}
	one := []iphone.Target{{Phone: iphone.Phone{Port: "1-2", Serial: "SER1", Bus: 1, Dev: 4}, Carrier: true}}
	if got := k.watchTargets(func() ([]iphone.Target, error) { return one, nil }); len(got) != 1 {
		t.Fatalf("a read with one phone: %v", got)
	}
	if got := k.watchTargets(func() ([]iphone.Target, error) { return nil, errors.New("netlink: no buffer space") }); len(got) != 1 || got[0].Phone.Serial != "SER1" {
		t.Errorf("a failed read gave %v, want the phone given last", got)
	}
	if got := k.watchTargets(func() ([]iphone.Target, error) { return nil, nil }); len(got) != 0 {
		t.Errorf("the control: a read with no phone gave %v", got)
	}
}

// A-4004: the advertisement listener's wanted interfaces and the follow time come from
// the running config's layer alone. A layer built for a candidate without ra-default-check leaves
// them; the control is the same config built as the running one.
func TestALayerForACandidateLeavesTheAdvertisementListener(t *testing.T) {
	const chk = "01J0000000000000000000000K"
	withCheck := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		st, ck := o["/ipv6/settings/interface"], o["/routing/check"]
		b.Put(ck.Path, row(t, ck, chk, map[string]any{"name": "far", "target": "2001:db8:fa::250", "gateway": "current-router", "source-interface": "wan1"}))
		b.Put(st.Path, row(t, st, "01J0000000000000000000000A", map[string]any{"interface": "wan1", "accept-ra": "2", "ra-default-check": chk}))
	})
	without := effective(t, func(*schema.Builder, map[string]*schema.Object) {})
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	k := &Kernel{checks: newCheckManager(func() time.Time { return now })}
	rt := wan.New(withCheck.Registry, slog.New(slog.DiscardHandler), func() time.Time { return now })
	rt.Add(k)
	state := func() (map[string]bool, map[string]time.Duration) {
		k.ra.mu.Lock()
		defer k.ra.mu.Unlock()
		return maps.Clone(k.ra.wanted), maps.Clone(k.ra.extra)
	}
	rt.Layer(withCheck.Config, nil, true)
	w0, x0 := state()
	if !w0["wan1"] {
		t.Fatalf("the control: wan1 has a check and no router, and is not wanted: %v", w0)
	}
	rt.Layer(without.Config, nil, false)
	if w, x := state(); !maps.Equal(w, w0) || !maps.Equal(x, x0) {
		t.Errorf("a candidate's layer changed the listener: wanted %v (was %v), extra %v (was %v)", w, w0, x, x0)
	}
	rt.Layer(without.Config, nil, true)
	if w, _ := state(); w["wan1"] {
		t.Errorf("the control: the running config without the check still wants wan1: %v", w)
	}
}

// A-5482: a port with an ethernet row in the running config reads as the config's
// (owner static) in /interface, though a row that changes nothing is never put on record. The installer's
// old row had only default-name; it counts as the newer named row does. Controls: a port with no row is
// the kernel's, and a candidate's row (a dry run) changes nothing.
func TestAPortWithARowIsTheConfigs(t *testing.T) {
	with := func(running bool, rows ...map[string]any) *schema.Effective {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			for i, f := range rows {
				b.Put(iface.Ethernet.Path, row(t, o[iface.Ethernet.Path], "01J0000000000000000000E00"+string(rune('A'+i)), f))
			}
		})
		e.Running = running
		return e
	}
	k := &Kernel{}
	s := &Links{k: k}
	owner := func(n string) string { return linkOwner(n, "ethernet", k.hasPortRow(n), nil) }
	if _, err := s.Desired(with(true, map[string]any{"default-name": "eth0"}, map[string]any{"default-name": "eth1", "name": "eth1"},
		map[string]any{"default-name": "eth2", "name": "wan"})); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"eth0": "static", "eth1": "static", "wan": "static", "eth3": "kernel", "eth2": "kernel"} {
		if got := owner(n); got != want {
			t.Errorf("%s: owner %s, want %s", n, got, want)
		}
	}
	if _, err := s.Desired(with(false, map[string]any{"default-name": "eth3"})); err != nil {
		t.Fatal(err)
	}
	if owner("eth3") != "kernel" || owner("eth0") != "static" {
		t.Errorf("a dry run's rows were taken: eth3 %s, eth0 %s", owner("eth3"), owner("eth0"))
	}
}
