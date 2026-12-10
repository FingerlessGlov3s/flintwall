//go:build linux

package nettest

import (
	"strings"
	"testing"
	"time"
)

// The lab half of the permission fixes that needs two boxes (A-3932, A-3990, A-3999): what pairing hands
// over. A pair made by root (the only way it can be made now: the commit of the role, pin and sync link is
// refused to a group without everything, to a token, and to a web session with no password, which the unit
// tests and TestR8PermLab check). On the primary a user in full with an SSH key is added; the secondary takes
// the user and the key with no commit of its own, which is why pairing is guarded like a root key. Then the
// secondary's firewall is read with nft for the replicator's port: which interface it is open on. On a sync
// link of each family. The pair is two boxes on this VM; with FLINTWALL_HA_SYNC_NICS the link is two of the
// VM's own NICs on one segment.
func TestR8PermPairingHandsOverUsers(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	for _, fam := range []struct {
		name  string
		sync6 bool
	}{{"IPv4", false}, {"IPv6", true}} {
		t.Run(fam.name, func(t *testing.T) {
			p := newHAPairOn(t, nil, fam.sync6)
			has := func(b *Box, path, field, value string) bool {
				for _, r := range b.Rows(path) {
					if v, _ := r[field].(string); v == value {
						return true
					}
				}
				return false
			}
			// Control first: the secondary has no such user before.
			if has(p.b, "/rest/system/user", "name", "mallory") {
				t.Fatal("the secondary has mallory before the primary made her")
			}
			x := p.a.Begin()
			x.Add("/system/user", obj{"name": "mallory", "group": "full", "password": "Correct-Horse-9-Battery-r8", "allowed-address": []string{"192.0.2.0/24", "2001:db8:1::/48"}})
			if r := x.commitAcked(); r.Status != "applied" {
				t.Fatalf("the primary's commit of mallory: %s\n%s", r.Status, r.raw)
			}
			x = p.a.Begin()
			x.Add("/system/user/ssh-key", obj{"user": "mallory", "key": key})
			if r := x.commitAcked(); r.Status != "applied" {
				t.Fatalf("the primary's commit of mallory's key: %s\n%s", r.Status, r.raw)
			}
			deadline := time.Now().Add(60 * time.Second)
			for time.Now().Before(deadline) && !(has(p.b, "/rest/system/user", "name", "mallory") && has(p.b, "/rest/system/user/ssh-key", "key", key)) {
				time.Sleep(500 * time.Millisecond)
			}
			if !has(p.b, "/rest/system/user", "name", "mallory") || !has(p.b, "/rest/system/user/ssh-key", "key", key) {
				p.dump(t)
				t.Fatalf("the secondary did not take the primary's user and key in 60s")
			}
			t.Logf("pass: the secondary took mallory (full) and her SSH key from the primary, with no commit of its own (%s sync link)", fam.name)
			// Which interface the replicator's port is open on, on the secondary.
			rules := p.b.NS.Run("nft", "list", "ruleset")
			var lines []string
			for _, l := range strings.Split(rules, "\n") {
				if strings.Contains(l, "8731") {
					lines = append(lines, strings.TrimSpace(l))
				}
			}
			t.Logf("the secondary's rules naming the replicator's port 8731: %q", lines)
			for _, l := range lines {
				if strings.Contains(l, "accept") && !strings.Contains(l, "sync0") {
					t.Errorf("the replicator's port is accepted off the sync link: %s", l)
				}
			}
		})
	}
}
