package main

import (
	"context"
	"errors"
	"testing"
)

// The lease and check sources of an addon's events return the error of a failed read and never a
// partial set. Controls: with every read working the full set comes back, for both
// families' leases.
func TestEventSourcesDoNotHideErrors(t *testing.T) {
	ctx := context.Background()
	rows := map[string][]map[string]any{
		"/ip/dhcp-server/active":   {{"address": "192.0.2.10", "mac-address": "02:00:00:00:00:01"}},
		"/ipv6/dhcp-server/active": {{"address": "2001:db8::10", "client-id": "00:01"}},
	}
	failing := ""
	read := func(_ context.Context, p string) ([]map[string]any, error) {
		if p == failing {
			return nil, errors.New("lease file unreadable")
		}
		return rows[p], nil
	}
	got, err := leaseSource(read)(ctx, "port-mapping")
	if err != nil || len(got) != 2 || got["192.0.2.10"] == nil || got["2001:db8::10"] == nil {
		t.Fatalf("control: %v, %v", got, err)
	}
	for _, p := range []string{"/ip/dhcp-server/active", "/ipv6/dhcp-server/active"} {
		failing = p
		if got, err := leaseSource(read)(ctx, "port-mapping"); err == nil {
			t.Errorf("a failed read of %s gave %v as the leases", p, got)
		}
	}

	status := func(_ context.Context, name string) (map[string]any, error) {
		if name == "broken" {
			return nil, errors.New("no status")
		}
		return map[string]any{"state": "up"}, nil
	}
	names := []string{"wan1"}
	got, err = checkSource(func() []string { return names }, status)(ctx, "x")
	if err != nil || len(got) != 1 {
		t.Fatalf("control: %v, %v", got, err)
	}
	names = []string{"wan1", "broken"}
	if got, err := checkSource(func() []string { return names }, status)(ctx, "x"); err == nil {
		t.Errorf("a check whose status failed was left out: %v", got)
	}
}

// System.ha.state carries the box's role and its peer's, as one item; a role change is a change
// of that item; a status that cannot be read is an error, not "no HA". Control: both roles are told apart.
func TestHAStateSource(t *testing.T) {
	ctx := context.Background()
	st := map[string]any{"role": "active", "config-role": "primary", "peer-state": "up", "peer-role": "standby", "noise": 1}
	var err error
	src := haSource(func(context.Context) (map[string]any, error) { return st, err })
	got, e := src(ctx, "x")
	item, _ := got["box"].(map[string]any)
	if e != nil || len(got) != 1 || item["role"] != "active" || item["peer-role"] != "standby" || item["noise"] != nil {
		t.Fatalf("active: %v %v", got, e)
	}
	st = map[string]any{"role": "standby", "config-role": "secondary", "peer-state": "up", "peer-role": "active"}
	got, _ = src(ctx, "x")
	if item, _ := got["box"].(map[string]any); item["role"] != "standby" {
		t.Errorf("a role change was not seen: %v", got)
	}
	err = errors.New("no status")
	if got, e := src(ctx, "x"); e == nil {
		t.Errorf("a status that failed was taken as no HA: %v", got)
	}
}
