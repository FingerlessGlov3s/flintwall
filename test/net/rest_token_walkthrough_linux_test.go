//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestRESTDocsTokenWalkthrough is REST-DOCS-3: the REST pages (reference/rest/_index.md, changes.md) show a group, a user
// and a token made over the API and then one change made with the token. This makes exactly those rows (the group
// api-ops with /ip:read,write, the commit permission and the api channel; the user automation; the token backup-script
// with the scope /ip:read,write) and then does what the pages do over HTTPS from a host on each family with the
// token alone: open a candidate, stage an address, validate, commit. What the pages say a token's rights are is read
// from the replies: inside its scope served, outside it 403, a token with no commit permission stages and cannot commit
// (and the same token with the permission commits), and a token that asks for more than its group holds is refused when
// it is made. Every refusal has its control, the same request with a token that may.
func TestRESTDocsTokenWalkthrough(t *testing.T) {
	var docs, committer apiToken
	r := newWebRig(t, func(x *Tx, r *webRig) {
		x.Add("/interface/loopback", obj{"name": "lo7"})
		x.Add("/system/user/group", obj{"name": "api-ops", "path-rules": []string{"/ip:read,write", "/ipv6:read,write"}, "permissions": []string{"commit"}, "login-channels": []string{"api"}})
		x.Add("/system/user", obj{"name": "automation", "group": "api-ops", "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
		from := []string{"10.0.0.0/8", "2001:db8::/32"}
		// The token as the page makes it: no permissions of its own.
		docs = addToken(x, obj{"name": "backup-script", "user": "automation", "scope": []string{"/ip:read,write", "/ipv6:read,write"}, "allowed-from": from})
		committer = addToken(x, obj{"name": "committer", "user": "automation", "scope": []string{"/ip:read,write", "/ipv6:read,write"}, "permissions": []string{"commit"}, "allowed-from": from})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort})
	})
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return r.b.Status("/system/service/api", "")["state"] == "running"
	})
	call := func(f family, method, path, token, cand string, body any) (string, string) {
		t.Helper()
		args := []string{"-X", method, "-H", "Authorization: Bearer " + token}
		if cand != "" {
			args = append(args, "-H", "X-Flintwall-Candidate: "+cand)
		}
		if body != nil {
			raw, _ := json.Marshal(body)
			args = append(args, "-H", "Content-Type: application/json", "-d", string(raw))
		}
		return get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, path), args...)
	}
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		addr := f.pick("192.0.2.10/32", "2001:db8:1::10/128")
		addrPath := f.pick("/rest/ip/address", "/rest/ipv6/address") // each family has its own table, and a scope names the tree
		// Reads inside the scope, and the zone list outside it.
		if c, b := call(f, "GET", addrPath, docs.value, "", nil); c != "200" {
			t.Fatalf("%s: the page's token reads /ip/address: %s %s", name, c, b)
		}
		if c, _ := call(f, "GET", "/rest/firewall/zone", docs.value, "", nil); c != "403" {
			t.Errorf("%s: the page's token reads the zones, outside its scope: %s", name, c)
		}
		if c, _ := call(f, "GET", "/rest/firewall/zone", committer.value, "", nil); c != "403" {
			t.Errorf("%s: the committer token reads the zones, outside its scope: %s", name, c)
		}
		// Step 1 of changes.md, with the page's token: a candidate.
		c, b := call(f, "POST", "/rest/candidate", docs.value, "", nil)
		var cand struct {
			ID string `json:"id"`
		}
		if json.Unmarshal([]byte(b), &cand); c != "201" || cand.ID == "" {
			t.Fatalf("%s: opening a candidate with the page's token: %s %s", name, c, b)
		}
		// Step 2: stage an address, in scope (served) and in another object (refused: the control for the 403 is the address).
		if c, b := call(f, "POST", addrPath, docs.value, cand.ID, obj{"interface": "lo7", "address": addr}); c != "201" || !strings.Contains(b, `"pending": 1`) && !strings.Contains(b, `"pending":1`) {
			t.Errorf("%s: staging the address with the page's token: %s %s", name, c, b)
		}
		if c, _ := call(f, "POST", "/rest/firewall/zone", docs.value, cand.ID, obj{"name": "X"}); c != "403" {
			t.Errorf("%s: staging a zone with a token scoped to /ip: %s", name, c)
		}
		// Step 4: the diff is a read, and validating is a commit that does not apply: the page's token has no commit
		// permission, so the diff is served and the validation refused (the page says so since this walk-through).
		if c, b := call(f, "GET", "/rest/diff", docs.value, cand.ID, nil); c != "200" {
			t.Errorf("%s: the diff with the page's token: %s %s", name, c, b)
		}
		if c, b := call(f, "GET", "/rest/validate", docs.value, cand.ID, nil); c != "403" || !strings.Contains(b, "E-PERM") {
			t.Errorf("%s: validating with a token that has no commit permission: %s %s", name, c, b)
		}
		// Step 6: the commit. The page's token has no commit permission: it can stage but not commit, and the page says so.
		cc, cb := call(f, "POST", "/rest/commit", docs.value, cand.ID, obj{"message": "Add the address"})
		if cc != "403" {
			t.Errorf("%s: the page's token has no commit permission and its commit is answered %s %s", name, cc, cb)
		}
		// The control: the candidate is still staged, and the token that holds the permission commits its own.
		c, b = call(f, "POST", "/rest/candidate", committer.value, "", nil)
		cand.ID = ""
		if json.Unmarshal([]byte(b), &cand); c != "201" || cand.ID == "" {
			t.Fatalf("%s: opening a candidate with the committer token: %s %s", name, c, b)
		}
		if c, b := call(f, "POST", addrPath, committer.value, cand.ID, obj{"interface": "lo7", "address": addr}); c != "201" {
			t.Errorf("%s: staging with the committer token: %s %s", name, c, b)
		}
		if c, b := call(f, "GET", "/rest/validate", committer.value, cand.ID, nil); c != "200" {
			t.Errorf("%s: the control, validating with the committer token: %s %s", name, c, b)
		}
		if c, b := call(f, "POST", "/rest/commit", committer.value, cand.ID, obj{"message": "Add the address", "acknowledge": []string{"W-FW-01"}}); c != "200" {
			t.Errorf("%s: the committer token's commit: %s %s", name, c, b)
		}
		// What the commit did, as the box has it: the kernel's address on lo7 and the row read back with the token.
		want := strings.Split(addr, "/")[0]
		if out := r.b.NS.IP("addr", "show", "dev", "lo7"); !strings.Contains(out, want) {
			t.Errorf("%s: the committed address %s is not on lo7: %s", name, want, out)
		}
		if _, b := call(f, "GET", addrPath, docs.value, "", nil); !strings.Contains(b, want) {
			t.Errorf("%s: the page's token reads /ip/address and the committed row is not in it: %s", name, b)
		}
	}
	// A token never goes beyond its group (the page: "never more"): one scoped to the whole tree for a group that holds /ip alone is refused when it
	// is made, and the same token inside the group's rules is the control.
	x := r.b.Begin()
	x.Add("/system/user/api-token", obj{"name": "wide", "user": "automation", "scope": []string{"/:read,write"}, "allowed-from": []string{"10.0.0.0/8"}})
	if rep := x.CommitRaw(); rep.Status == "applied" || !strings.Contains(rep.raw, "E-TOKEN-2") {
		t.Errorf("a token scoped to / for a group that holds /ip alone: %s", rep.raw)
	}
	x.Discard()
	x = r.b.Begin()
	x.Add("/system/user/api-token", obj{"name": "narrow", "user": "automation", "scope": []string{"/ip:read"}, "allowed-from": []string{"10.0.0.0/8"}})
	if rep := x.CommitRaw(); rep.Status != "applied" {
		t.Errorf("the control, a token inside its group's rules: %s", rep.raw)
	}
}
