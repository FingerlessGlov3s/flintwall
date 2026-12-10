//go:build linux

package nettest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// T-TOKEN-2: a token manages users only when its row lists the user-admin permission, over the API
// service from a host on each family. The expected results come from the policy each token is given.
// Deny: the token without the permission, same user, same scope, is refused a write to a user; the token
// with it is still refused a user whose group holds more than its own user's, and a person's login
// action. Control: the token with the permission makes the same change and it lands, and the audit log
// names the token.

// apiJSON is curl from a host with a token to the API service: a method, a path, an optional candidate
// and a JSON body.
func apiJSON(h *fwHost, f family, method, path, token, cand string, body any) (code string, data string) {
	args := []string{"-X", method, "-H", "Authorization: Bearer " + token, "-H", "Content-Type: application/json"}
	if cand != "" {
		args = append(args, "-H", "X-Flintwall-Candidate: "+cand)
	}
	b := "{}"
	if body != nil {
		raw, _ := json.Marshal(body)
		b = string(raw)
	}
	args = append(args, "-d", b)
	return get(h, webURL(h.gw(f), apiPort, path), args...)
}

func TestAPITokenUserAdmin(t *testing.T) {
	var adm, plain apiToken
	r := newWebRig(t, func(x *Tx, r *webRig) {
		from := []string{"10.0.0.0/8", "2001:db8::/32"}
		x.Add("/system/user/group", obj{"name": "helpdesk", "path-rules": []string{"/system/user:read,write"},
			"permissions": []string{"commit", "user-admin"}, "login-channels": []string{"api"}})
		x.Add("/system/user/group", obj{"name": "viewer", "path-rules": []string{"/system/user:read"}, "login-channels": []string{"api"}})
		x.Add("/system/user", obj{"name": "dan", "group": "helpdesk", "password": webPW, "allowed-address": from})
		for _, n := range []string{"bob4", "bob6"} {
			x.Add("/system/user", obj{"name": n, "group": "viewer", "password": webPW, "allowed-address": from})
		}
		x.Add("/system/user", obj{"name": "eve", "group": "full", "password": webPW, "allowed-address": from})
		mk := func(name string, perms ...string) apiToken {
			return addToken(x, obj{"name": name, "user": "dan", "scope": []string{"/system/user:read,write"}, "permissions": perms,
				"allowed-from": from, "expires": "30d"})
		}
		adm = mk("adm", "commit", "user-admin")
		plain = mk("plain", "commit")
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort})
	})
	b := r.b
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return b.Status("/system/service/api", "")["state"] == "running"
	})
	disabled := func(user string) bool {
		v, _ := b.Get("/rest/system/user/" + user)["disabled"].(bool)
		return v
	}
	// edit opens a candidate as the token, sets disabled on a user, and commits. It returns the codes of
	// the three steps and the commit's body.
	edit := func(h *fwHost, f family, tok apiToken, user string) (open, set, commit, body string) {
		var out struct {
			ID string `json:"id"`
		}
		open, data := apiJSON(h, f, "POST", "/rest/candidate", tok.value, "", obj{})
		json.Unmarshal([]byte(data), &out)
		if open != "201" && open != "200" {
			return open, "", "", data
		}
		set, data = apiJSON(h, f, "PATCH", "/rest/system/user/"+user, tok.value, out.ID, obj{"disabled": true})
		if set != "200" {
			apiJSON(h, f, "DELETE", "/rest/candidate", tok.value, out.ID, nil)
			return open, set, "", data
		}
		commit, body = apiJSON(h, f, "POST", "/rest/commit", tok.value, out.ID, obj{"message": "token edit"})
		return open, set, commit, body
	}
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		user := f.pick("bob4", "bob6")
		// Deny: without user-admin the write is refused at the set, and nothing changed.
		_, set, _, body := edit(r.mgmt, f, plain, user)
		if set != "403" {
			t.Errorf("%s: a token without user-admin set a user: %s %s", name, set, body)
		}
		if disabled(user) {
			t.Fatalf("%s: a user changed after the token without user-admin was refused", name)
		}
		// Control: the token with it, from the same host, makes the same change and it lands.
		open, set, commit, body := edit(r.mgmt, f, adm, user)
		if (open != "201" && open != "200") || set != "200" || commit != "200" || !strings.Contains(body, "applied") {
			t.Errorf("%s: control, the token with user-admin: %s %s %s %s", name, open, set, commit, body)
		}
		if !disabled(user) {
			t.Errorf("%s: control, the token with user-admin's change did not land", name)
		}
	}
	// Still bound by the escalation rule (eve is in full, dan's group holds less), from each family.
	for _, f := range fams {
		_, set, commit, body := edit(r.mgmt, f, adm, "eve")
		if set == "200" && (commit == "200" && strings.Contains(body, "applied") || !strings.Contains(body, "E-GROUP-5")) {
			t.Errorf("%s: the token with user-admin on a user in a higher group: %s %s %s", f.pick("IPv4", "IPv6"), set, commit, body)
		}
		if disabled("eve") {
			t.Fatalf("%s: eve was disabled by a token whose group holds less", f.pick("IPv4", "IPv6"))
		}
		// A-2836: set-password and expire-password on another user are the token's with user-admin; on its
		// own user, without the permission, and the other login actions and rotate they are still refused.
		name, target := f.pick("IPv4", "IPv6"), f.pick("bob4", "bob6")
		pwChanged := func() any { return b.Status("/system/user", target)["password-changed"] }
		act := func(tok apiToken, path, user, action string, body obj) (string, string) {
			return apiJSON(r.mgmt, f, "POST", path+"/"+user+"/action/"+action, tok.value, "", body)
		}
		for _, tc := range []struct {
			what, user, action string
			tok                apiToken
		}{
			{"without user-admin on another user", target, "set-password", plain},
			{"without user-admin on another user", target, "expire-password", plain},
			{"with user-admin on its own user", "dan", "set-password", adm},
			{"with user-admin on its own user", "dan", "expire-password", adm},
			{"with user-admin, a TOTP action", target, "enrol-totp", adm},
			{"with user-admin, a TOTP reset", target, "reset-totp", adm},
		} {
			// Only set-password takes the password: another action has no such argument, which is refused as an unknown one.
			args := obj{}
			if tc.action == "set-password" {
				args = obj{"password": "Correct-Horse-9-Battery"}
			}
			if c, data := act(tc.tok, "/rest/system/user", tc.user, tc.action, args); c != "403" || !strings.Contains(data, "E-USER-7") {
				t.Errorf("%s: %s (%s): %s %s", name, tc.action, tc.what, c, data)
			}
		}
		if c, data := apiJSON(r.mgmt, f, "POST", "/rest/system/user/api-token/"+adm.id+"/action/rotate", adm.value, "", obj{}); c != "403" || !strings.Contains(data, "E-USER-7") {
			t.Errorf("%s: rotate by a token with user-admin: %s %s", name, c, data)
		}
		if mc, _ := b.Get("/rest/system/user/" + target)["must-change-password"].(bool); mc {
			t.Fatalf("%s: a refused action expired %s", name, target)
		}
		// Controls: expire, then set, by the token with user-admin on another user; each shows in the box.
		before := pwChanged()
		if c, data := act(adm, "/rest/system/user", target, "expire-password", obj{}); c != "200" {
			t.Fatalf("%s: control, expire-password by the token with user-admin: %s %s", name, c, data)
		}
		if mc, _ := b.Get("/rest/system/user/" + target)["must-change-password"].(bool); !mc {
			t.Errorf("%s: control, expire-password did not set must-change-password", name)
		}
		if c, data := act(adm, "/rest/system/user", target, "set-password", obj{"password": "Correct-Horse-9-Battery"}); c != "200" {
			t.Fatalf("%s: control, set-password by the token with user-admin: %s %s", name, c, data)
		}
		if mc, _ := b.Get("/rest/system/user/" + target)["must-change-password"].(bool); mc || pwChanged() == "" {
			t.Errorf("%s: control, after set-password must-change %v, changed %v (before %v)", name, mc, pwChanged(), before)
		}
	}
	// The audit log names the token for the change it made, and no entry of the other token took one.
	var log struct {
		Entries []struct {
			Token  string `json:"token-name"`
			Event  string `json:"event"`
			Result string `json:"result"`
			Path   string `json:"path"`
		} `json:"entries"`
	}
	code, data := b.do("GET", "/rest/audit?limit=10000", "", nil)
	if code != 200 || json.Unmarshal(data, &log) != nil {
		t.Fatalf("reading the audit log: %d %s", code, data)
	}
	named, other := 0, 0
	for _, e := range log.Entries {
		if e.Token == "dan/adm" && e.Event == "commit.applied" {
			named++
		}
		if e.Token == "dan/plain" && strings.HasPrefix(e.Event, "commit") {
			other++
		}
	}
	if named < 2 || other != 0 {
		t.Errorf("audit: %d commits named dan/adm (want 2, one a family), %d named dan/plain (want 0)", named, other)
	}
}
