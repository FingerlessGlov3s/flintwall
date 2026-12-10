//go:build linux

package nettest

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// T-HO-2 (A-5713, MCP-25): a restore of a JSON export under a passphrase whose VLAN and WireGuard rows carry
// other ids than the box's rows of the same names, as an export from another install, or from before a row was
// deleted and made again, does. Before the fix the commit was reverted at verify: the old row's record planned
// `remove vlan v7` and `remove wireguard wg1` after the new rows had found the interfaces by name. The
// expected result is the policy that a restore of a box's own configuration lands (status applied), and what it
// holds is read from the kernel afterwards, never from the reply: v7 and wg1 up, the IPv4 and IPv6 addresses on
// each, and the key the sealed bundle carried in wg1 (the box holds another key before the restore). Since
// A-5748 the import keeps the box's own ids, so the restore removes nothing; the rows are then removed and
// added again by hand in one commit, the handover's own case (A-5713), read the same way. Controls:
// before the restore the rows' ids differ from the file's, the kernel has none of the addresses and another key;
// after it, removing the restored rows removes both interfaces, which only a record that went with the
// handover can do (a lost record would leave them as not the box's).
func TestRestoreWithOtherRowIDsKeepsVLANAndWireGuard(t *testing.T) {
	key := func(seed byte) string {
		k := make([]byte, 32)
		for i := range k {
			k[i] = seed + byte(i)
		}
		k[0] &= 248
		k[31] = k[31]&127 | 64
		return base64.StdEncoding.EncodeToString(k)
	}
	wgKey, otherKey := key(1), key(101)
	const (
		v4a, v6a = "192.0.2.1/24", "2001:db8:7::1/64"
		w4a, w6a = "198.51.100.1/24", "2001:db8:77::1/64"
		pass     = "export-pass-0123456789"
	)
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "p0", peer, "q0")
	b.Start()
	addRows := func(x *Tx, k string) (vlanID, wgID string) {
		vlanID = x.Add("/interface/vlan", obj{"name": "v7", "vlan-id": 7, "parent": "p0"})
		wgID = x.Add("/interface/wireguard", obj{"name": "wg1", "listen-port": 51821, "private-key": k})
		x.Add("/ip/address", obj{"address": v4a, "interface": "v7"})
		x.Add("/ipv6/address", obj{"address": v6a, "interface": "v7", "no-dad": true})
		x.Add("/ip/address", obj{"address": w4a, "interface": "wg1"})
		x.Add("/ipv6/address", obj{"address": w6a, "interface": "wg1", "no-dad": true})
		return
	}
	x := b.Begin()
	x.Add("/interface/ethernet", obj{"default-name": "p0"})
	oldVLAN, oldWG := addRows(x, wgKey)
	x.Commit()

	up := func(n string) bool {
		if !b.NS.Has(n) {
			return false
		}
		flags, _ := b.NS.LinkJSON(n)["flags"].([]any)
		for _, f := range flags {
			if f == "UP" {
				return true
			}
		}
		return false
	}
	wgRead := func() string {
		out, err := b.NS.Try("wg", "show", "wg1", "private-key")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	}
	holds := func() bool {
		return up("v7") && up("wg1") && contains(b.NS.Addrs("v7"), v4a) && contains(b.NS.Addrs("v7"), v6a) &&
			contains(b.NS.Addrs("wg1"), w4a) && contains(b.NS.Addrs("wg1"), w6a)
	}
	eventually(t, 20*time.Second, "the source configuration is in the kernel", holds)
	if wgRead() != wgKey {
		t.Fatal("the source key is not in wg1")
	}

	code, exp := b.do("POST", "/rest/export", "", obj{"format": "json", "passphrase": pass})
	if code != 200 || !strings.Contains(string(exp), `"secrets"`) || strings.Contains(string(exp), wgKey) {
		t.Fatalf("the export under a passphrase: %d, secrets block %v, key in the clear %v", code, strings.Contains(string(exp), `"secrets"`), strings.Contains(string(exp), wgKey))
	}
	var doc map[string]any
	if err := json.Unmarshal(exp, &doc); err != nil {
		t.Fatal(err)
	}

	// The box as it is once the rows were deleted and made again: same names, new ids, another key.
	x = b.Begin()
	for _, p := range []string{"/interface/vlan", "/interface/wireguard", "/ip/address", "/ipv6/address"} {
		for _, row := range b.Rows("/rest" + p) {
			if strings.HasPrefix(p, "/interface/") || row["interface"] == "v7" || row["interface"] == "wg1" {
				x.Del(p, row["id"].(string))
			}
		}
	}
	x.Commit()
	eventually(t, 20*time.Second, "v7 and wg1 are gone with their rows", func() bool { return !b.NS.Has("v7") && !b.NS.Has("wg1") })
	x = b.Begin()
	newVLAN, newWG := addRows(x, otherKey)
	x.Commit()
	eventually(t, 20*time.Second, "v7 and wg1 are back under their new rows", holds)
	// Controls: the rows' ids are not the file's, and the kernel holds the other key.
	if newVLAN == oldVLAN || newWG == oldWG || strings.Contains(string(exp), newVLAN) || strings.Contains(string(exp), newWG) {
		t.Fatalf("control: the new rows have the file's ids (vlan %v, wireguard %v), so this restores nothing of another install", newVLAN == oldVLAN, newWG == oldWG)
	}
	if wgRead() != otherKey {
		t.Fatal("control: before the restore wg1 does not hold the other key, so the key read after proves nothing")
	}
	v7Index, wgIndex := b.NS.Index("v7"), b.NS.Index("wg1")

	// The restore: the file into a candidate, committed.
	y := b.Begin()
	if code, data := b.do("POST", "/rest/import", y.id, obj{"doc": doc, "passphrase": pass}); code != 200 || strings.Contains(string(data), "E-SECRET") {
		t.Fatalf("the import: %d %.400s", code, data)
	}
	r := y.CommitRaw()
	if r.Status == "needs-ack" {
		var ack []string
		for _, p := range r.Problems {
			ack = append(ack, p.Code)
		}
		r = y.CommitRaw(ack...)
	}
	if r.Status != "applied" {
		t.Fatalf("the restore was %s: %s", r.Status, r.raw)
	}
	// From the kernel: both interfaces up with both families' addresses, the file's key, and the same
	// interfaces as before (the index kept: the restore did not delete and make them again).
	eventually(t, 20*time.Second, "after the restore v7 and wg1 are up with their IPv4 and IPv6 addresses", holds)
	if got := wgRead(); got != wgKey {
		t.Errorf("after the restore wg1's key is not the one the sealed bundle carried (read %d bytes, the other key %v)", len(got), got == otherKey)
	}
	if b.NS.Index("v7") != v7Index || b.NS.Index("wg1") != wgIndex {
		t.Errorf("the restore made the interfaces again (index v7 %d to %d, wg1 %d to %d): nothing should have been removed", v7Index, b.NS.Index("v7"), wgIndex, b.NS.Index("wg1"))
	}
	// The import keeps the box's own ids (A-5748): the rows of the same names are the box's, changed, not
	// removed and added.
	if ids := []string{b.Rows("/rest/interface/vlan")[0]["id"].(string), b.Rows("/rest/interface/wireguard")[0]["id"].(string)}; ids[0] != newVLAN || ids[1] != newWG {
		t.Errorf("after the restore the rows' ids are %v, want the box's own %v", ids, []string{newVLAN, newWG})
	}

	// The same remove-and-add by hand, in one commit: the rows deleted and made again with new ids and the
	// other key, which hands the records over (A-5713). The interfaces stay (the same index), the key is
	// the new row's.
	x = b.Begin()
	for _, p := range []string{"/interface/vlan", "/interface/wireguard", "/ip/address", "/ipv6/address"} {
		for _, row := range b.Rows("/rest" + p) {
			if strings.HasPrefix(p, "/interface/") || row["interface"] == "v7" || row["interface"] == "wg1" {
				x.Del(p, row["id"].(string))
			}
		}
	}
	againVLAN, againWG := addRows(x, otherKey)
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("removing and adding the rows in one commit was %s: %s", r.Status, r.raw)
	}
	eventually(t, 20*time.Second, "after the remove-and-add v7 and wg1 are up with their IPv4 and IPv6 addresses", holds)
	if got := wgRead(); got != otherKey {
		t.Errorf("after the remove-and-add wg1's key is not the new row's (read %d bytes)", len(got))
	}
	if b.NS.Index("v7") != v7Index || b.NS.Index("wg1") != wgIndex {
		t.Errorf("the remove-and-add made the interfaces again (index v7 %d to %d, wg1 %d to %d)", v7Index, b.NS.Index("v7"), wgIndex, b.NS.Index("wg1"))
	}
	if ids := []string{b.Rows("/rest/interface/vlan")[0]["id"].(string), b.Rows("/rest/interface/wireguard")[0]["id"].(string)}; ids[0] != againVLAN || ids[1] != againWG {
		t.Errorf("after the remove-and-add the rows' ids are %v, want the new rows'", ids)
	}

	// The rows took the records over: removing them removes the interfaces.
	x = b.Begin()
	for _, p := range []string{"/interface/vlan", "/interface/wireguard", "/ip/address", "/ipv6/address"} {
		for _, row := range b.Rows("/rest" + p) {
			if strings.HasPrefix(p, "/interface/") || row["interface"] == "v7" || row["interface"] == "wg1" {
				x.Del(p, row["id"].(string))
			}
		}
	}
	x.Commit()
	eventually(t, 20*time.Second, "the restored rows' interfaces are removed with their rows", func() bool { return !b.NS.Has("v7") && !b.NS.Has("wg1") })
}
