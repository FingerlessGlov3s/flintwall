//go:build linux

package nettest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// T-MCP-12 (A-5735, A-5736, MCP-22): an API token restores a JSON export under a passphrase whose rows carry other
// ids than the box's own, as an export from another install of the box does, with the box's accounts kept.
// On an installed image (test/os/tests/80-secretref.sh, box D) that commit was applied and then reverted at
// its verify step, the reason withheld from the token. The cause: the port's old row was released after the
// new row for the same port had been applied, which put the port back down, as it was before the first row
// touched it. Here the same on the real stack: the real flintwalld and flintwall-web, a real NIC (only a real
// NIC is an Ethernet port), the token's requests from another namespace on IPv4 and on IPv6.
//
// The expected result comes from the policy, not the product: a restore of a box's own configuration lands
// (status applied), and what it holds is read from the kernel afterwards, never from the reply: the port up,
// its IPv4 and IPv6 addresses on it, the WireGuard key the sealed bundle carried. Controls: before each restore
// the kernel holds none of it (so the reads can come out the other way), and the token still works after.
// Should a restore be reverted, the test fails with the reason the token was given, and that reason must be the
// verify step's own, not "withheld" (the token reads every path).

// tokCall is one API request with a token, from a host, the body written to a file (an export is larger than
// a command line): the status code and the body.
func tokCall(t *testing.T, h *fwHost, f family, token, method, path, cand string, body any) (string, []byte) {
	t.Helper()
	args := []string{"-sk", "--max-time", "120", "-o", "/dev/stdout", "-w", "\n%{http_code}", "-X", method, "-H", "Authorization: Bearer " + token}
	if cand != "" {
		args = append(args, "-H", "X-Flintwall-Candidate: "+cand)
	}
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		bf := filepath.Join(os.TempDir(), fmt.Sprintf("mcp22body-%d", time.Now().UnixNano()))
		if err := os.WriteFile(bf, data, 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(bf)
		args = append(args, "-H", "Content-Type: application/json", "--data-binary", "@"+bf)
	}
	out, _ := h.ns.Try("curl", append(args, webURL(h.gw(f), apiPort, path))...)
	i := strings.LastIndex(out, "\n")
	if i < 0 {
		return "000", nil
	}
	return strings.TrimSpace(out[i+1:]), []byte(out[:i])
}

func TestTokenRestoreWithOtherRowIDsKeepsThePort(t *testing.T) {
	// A made-up key, already clamped as the kernel clamps one, so the kernel reads back the same text.
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	wgKey := base64.StdEncoding.EncodeToString(k)
	const (
		// The NIC keeps its own name: it is moved into a box that is already running, which binds a port's name
		// when it first sees it, and a rename in the moment between would make a release name it back.
		port  = "eth3"
		addr4 = "198.51.100.1/24"
		addr6 = "2001:db8:22::1/64"
		pass  = "export-pass-0123456789"
	)
	var tok apiToken
	var baseMTU int // the NIC's own MTU, before any row: what a release puts back
	r := newWebRig(t, func(x *Tx, r *webRig) {
		moveNICSafe(r.b, port, port)
		// The core stops before the NIC is given back, or it puts the port's name back as the cleanup renames it,
		// and the NIC comes home under the box's name (seen once on this VM).
		t.Cleanup(r.b.Stop)
		// A run that failed may have sent the NIC home with a row's MTU: it starts from the usual one.
		r.b.NS.IP("link", "set", port, "mtu", "1500")
		baseMTU = r.b.NS.MTU(port)
		x.Add("/system/user/group", obj{"name": "ops", "path-rules": []string{"/:read", "/:write"}, "permissions": []string{"commit", "user-admin", "backup-secrets"},
			"login-channels": []string{"console", "ssh", "web", "api"}})
		x.Add("/system/user", obj{"name": "rst", "group": "ops", "password": webPW, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
		tok = addToken(x, obj{"name": "btk", "user": "rst", "scope": []string{"/:read", "/:write"}, "permissions": []string{"commit", "user-admin", "backup-secrets"},
			"allowed-from": []string{"10.0.0.0/8", "2001:db8::/32"}, "expires": "30d"})
		x.Add("/interface/ethernet", obj{"default-name": port, "mtu": baseMTU - 100})
		x.Add("/ip/address", obj{"address": addr4, "interface": port})
		x.Add("/ipv6/address", obj{"address": addr6, "interface": port, "no-dad": true})
		x.Add("/interface/wireguard", obj{"name": "wg1", "listen-port": 51821, "private-key": wgKey})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort})
	})
	b := r.b
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return b.Status("/system/service/api", "")["state"] == "running"
	})
	portUp := func() bool {
		if !b.NS.Has(port) {
			t.Logf("no %s in the box's namespace: %s", port, b.NS.IP("-br", "link"))
			return false
		}
		flags, _ := b.NS.LinkJSON(port)["flags"].([]any)
		for _, f := range flags {
			if f == "UP" {
				return true
			}
		}
		return false
	}
	released := func(what string) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !(b.NS.Has(port) && !portUp() && b.NS.MTU(port) == baseMTU) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not within 20s: up %v, MTU %d, want down at %d", what, portUp(), b.NS.MTU(port), baseMTU)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	wgRead := func() string {
		out, err := b.NS.Try("wg", "show", "wg1", "private-key")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	}
	eventually(t, 20*time.Second, "the port is up under its row", portUp)
	if !portUp() || !contains(b.NS.Addrs(port), addr4) || !contains(b.NS.Addrs(port), addr6) || wgRead() != wgKey {
		t.Fatalf("the source configuration is not in the kernel: up %v, addresses %v, key read %v", portUp(), b.NS.Addrs(port), wgRead() == wgKey)
	}

	// The export under a passphrase, by the token: the key sealed, not in the clear.
	code, exp := tokCall(t, r.mgmt, ipv4, tok.value, "POST", "/rest/export", "", obj{"format": "json", "passphrase": pass})
	if code != "200" || !strings.Contains(string(exp), `"secrets"`) || strings.Contains(string(exp), wgKey) {
		t.Fatalf("the export under a passphrase: %s, secrets block %v, key in the clear %v", code, strings.Contains(string(exp), `"secrets"`), strings.Contains(string(exp), wgKey))
	}

	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		// The box as a new install has it: the port's row, its addresses and the tunnel gone, then the port's
		// row made again, so its id is not the export's.
		x := b.Begin()
		for _, p := range []string{"/interface/ethernet", "/interface/wireguard", "/ip/address", "/ipv6/address"} {
			for _, row := range b.Rows("/rest" + p) {
				if p == "/interface/ethernet" || p == "/interface/wireguard" || row["interface"] == port {
					x.Del(p, row["id"].(string))
				}
			}
		}
		x.Commit()
		// Control for the release read at the end: the port's row removed, the port is let go of, which puts it
		// back down, as it was before a row first touched it (the NIC comes into the namespace down).
		released(n + ": the port is released, down and at its own MTU, with its row gone")
		x = b.Begin()
		newID := x.Add("/interface/ethernet", obj{"default-name": port, "mtu": baseMTU - 100})
		x.Commit()
		eventually(t, 20*time.Second, n+": the port is up again under its new row, at the row's MTU", func() bool { return portUp() && b.NS.MTU(port) == baseMTU-100 })
		// Controls: the kernel holds none of what the restore is to bring, so the reads after can tell.
		eventually(t, 20*time.Second, n+": the tunnel and the port's addresses are gone", func() bool {
			return !contains(b.NS.Addrs(port), addr4) && !contains(b.NS.Addrs(port), addr6) && !b.NS.Has("wg1")
		})
		if contains(b.NS.Addrs(port), addr4) || contains(b.NS.Addrs(port), addr6) || wgRead() != "" {
			t.Fatalf("%s, control: before the restore the kernel already has the addresses %v or the tunnel (%v)", n, b.NS.Addrs(port), wgRead() != "")
		}
		if strings.Contains(string(exp), newID) {
			t.Fatalf("%s, control: the port's new row has the export's id, so this restores nothing of another install", n)
		}

		// The file with the box's own accounts in place of the export's, as a token must leave its own rows be.
		var doc map[string]any
		json.Unmarshal(exp, &doc)
		code, ownb := tokCall(t, r.mgmt, f, tok.value, "GET", "/rest/export?format=json", "", nil)
		var own map[string]any
		if code != "200" || json.Unmarshal(ownb, &own) != nil {
			t.Fatalf("%s: the box's own export: %s", n, code)
		}
		objs := doc["objects"].(map[string]any)
		for p := range objs {
			if strings.HasPrefix(p, "/system/user") {
				delete(objs, p)
			}
		}
		for p, v := range own["objects"].(map[string]any) {
			if strings.HasPrefix(p, "/system/user") {
				objs[p] = v
			}
		}
		_, cb := tokCall(t, r.mgmt, f, tok.value, "POST", "/rest/candidate", "", obj{})
		var c struct{ ID string }
		json.Unmarshal(cb, &c)
		if code, ib := tokCall(t, r.mgmt, f, tok.value, "POST", "/rest/import", c.ID, obj{"doc": doc, "passphrase": pass}); code != "200" || strings.Contains(string(ib), "E-SECRET") {
			t.Fatalf("%s: the import: %s %.400s", n, code, ib)
		}
		var rep struct {
			Status   string
			Problems []struct{ Severity, Code, Message string }
			Failed   *struct{ Step, Subsystem, Error string }
		}
		acks := []string{"W-TOKEN-2"}
		for i := 0; i < 4; i++ {
			_, rb := tokCall(t, r.mgmt, f, tok.value, "POST", "/rest/commit", c.ID, obj{"message": "restore " + n, "confirm": "5m", "acknowledge": acks})
			rep.Problems, rep.Failed = nil, nil
			json.Unmarshal(rb, &rep)
			if rep.Status != "needs-ack" {
				break
			}
			for _, p := range rep.Problems {
				acks = append(acks, p.Code)
			}
		}
		if rep.Status != "applied" {
			why := "no failure given"
			if rep.Failed != nil {
				why = rep.Failed.Step + " " + rep.Failed.Subsystem + ": " + rep.Failed.Error
				if strings.HasPrefix(rep.Failed.Error, "withheld") {
					t.Errorf("%s: the restore's failure is withheld from a token that reads every path: %s", n, why)
				}
			}
			t.Fatalf("%s: the token's restore was %s (%s)", n, rep.Status, why)
		}
		if code, _ := tokCall(t, r.mgmt, f, tok.value, "POST", "/rest/commit/confirm", "", obj{}); code != "200" {
			t.Errorf("%s: confirming the restore: %s", n, code)
		}
		// The import kept the box's own id for the port's row (A-5748): the restore changed the row, it did not
		// remove and add it.
		for _, row := range b.Rows("/rest/interface/ethernet") {
			if row["default-name"] == port && row["id"] != newID {
				t.Errorf("%s: after the restore the port's row is %v, want the box's own id %s", n, row["id"], newID)
			}
		}
		// What the restore brought, from the kernel.
		if !portUp() {
			t.Errorf("%s: after the restore the port is down", n)
		}
		eventually(t, 20*time.Second, n+": both families' addresses on the port", func() bool {
			return contains(b.NS.Addrs(port), addr4) && contains(b.NS.Addrs(port), addr6)
		})
		if got := wgRead(); got != wgKey {
			t.Errorf("%s: the tunnel's key in the kernel is not the one the sealed bundle carried (read %d bytes)", n, len(got))
		}
		// Control: the token that made the restore still works, on each family.
		for _, g := range fams {
			if c := bearer(r.mgmt, g, "/rest/status", tok.value); c != "200" {
				t.Errorf("%s: after the restore the token gets %s on %s", n, c, g.pick("IPv4", "IPv6"))
			}
		}
	}
	// The restored row took the port's record over: removing it now lets the port go, as removing the first
	// row did above. Had the record been lost in the handover, the port would not be the box's to release and
	// would stay up.
	x := b.Begin()
	for _, p := range []string{"/interface/ethernet", "/ip/address", "/ipv6/address"} {
		for _, row := range b.Rows("/rest" + p) {
			if p == "/interface/ethernet" || row["interface"] == port {
				x.Del(p, row["id"].(string))
			}
		}
	}
	x.Commit()
	// The MTU tells a release from a port merely left with no row: only a release puts the NIC's own MTU back.
	released("the restored row's port is released when its row goes")
}
