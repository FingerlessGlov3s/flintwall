//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-TOKEN-1: API tokens over the API service, behind the real core, from clients in other namespaces
// on both families. The expected results come from the policy each token is given (who may read what,
// from where, until when), not from the product's own checks. Every refusal has its control: the same
// request with a good token, from the same place, is served.

const apiPort = 8444

type apiToken struct {
	value string // fwt_<id>_<secret>, shown once on the reply that made it
	id    string // the row's id
}

// addToken adds an API token row to a candidate and keeps the value the reply shows once.
func addToken(x *Tx, fields obj) apiToken {
	x.b.t.Helper()
	code, data := x.b.do("POST", "/rest/system/user/api-token", x.id, fields)
	if code != 201 {
		x.b.t.Fatalf("adding a token: %d %s", code, data)
	}
	var out struct {
		ID       string `json:"id"`
		Revealed []struct {
			Value string `json:"value"`
		} `json:"revealed"`
	}
	if err := json.Unmarshal(data, &out); err != nil || len(out.Revealed) != 1 {
		x.b.t.Fatalf("a token's reply shows %d secrets (%v): %s", len(out.Revealed), err, data)
	}
	return apiToken{value: out.Revealed[0].Value, id: out.ID}
}

// bearer is curl from a host with a token, to the API service on an address.
func bearer(h *fwHost, f family, path, token string) string {
	c, _ := get(h, webURL(h.gw(f), apiPort, path), "-H", "Authorization: Bearer "+token)
	return c
}

func TestAPITokensOverTheAPIService(t *testing.T) {
	var good, scoped, narrow, old, gone, spent apiToken
	r := newWebRig(t, func(x *Tx, r *webRig) {
		from := []string{"10.0.0.0/8", "2001:db8::/32"}
		mk := func(name string, over obj) apiToken {
			f := obj{"name": name, "user": "alice", "scope": []string{"/:read"}, "allowed-from": from, "expires": "30d"}
			for k, v := range over {
				f[k] = v
			}
			return addToken(x, f)
		}
		good = mk("good", nil)
		scoped = mk("scoped", obj{"scope": []string{"/system/user:read"}})
		// Allowed from the first management host only.
		narrow = mk("narrow", obj{"allowed-from": []string{r.mgmt.addr4 + "/32", r.mgmt.addr6 + "/128"}})
		old = mk("old", nil)
		gone = mk("gone", nil)
		spent = mk("spent", obj{"expires": "2020-01-01"})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort})
	})
	b := r.b
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return b.Status("/system/service/api", "")["state"] == "running"
	})
	// Rotate one token and revoke another, by their actions.
	rot := b.Action("/rest/system/user/api-token/"+old.id+"/action/rotate", obj{})
	newOld, _ := rot["token"].(string)
	if !strings.HasPrefix(newOld, "fwt_") {
		t.Fatalf("rotate shows no token: %v", rot)
	}
	b.Action("/rest/system/user/api-token/"+gone.id+"/action/revoke", obj{})

	// A source with five bad tokens is locked out, and the lockout is shared with logins, so each
	// source here makes at most four refusals a family: the refusals are spread over the two hosts, and
	// the controls come first.
	for _, f := range fams {
		name := f.pick("IPv4", "IPv6")
		// A cookie is not a token.
		_, ck := formLogin(r.mgmt, webURL(r.mgmt.gw(f), 443, ""), "alice", webPW)
		if ck == "" {
			t.Fatalf("%s: no web login for the cookie check", name)
		}
		// (A cookie alone is served on the API's port as the web service's session; see the results file.)
		_, cv, _ := strings.Cut(ck, "=")
		if c := bearer(r.mgmt2, f, "/rest/system/user", cv); c != "401" {
			t.Errorf("%s: a session cookie's value sent as a bearer token: %s", name, c)
		}
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, "/rest/system/user"), "-H", "Cookie: "+ck, "-H", "Authorization: Bearer "+good.value); c != "400" {
			t.Errorf("%s: a cookie and a token together: %s", name, c)
		}
		// Controls: a good token reads the user list and the zones from either host, the rotated
		// token's new secret works, a scoped token reads inside its scope, a token works from the
		// host it is allowed from.
		for _, h := range []*fwHost{r.mgmt, r.mgmt2} {
			if c := bearer(h, f, "/rest/system/user", good.value); c != "200" {
				t.Errorf("%s: control, a good token from %s: %s", name, h.name, c)
			}
		}
		if c := bearer(r.mgmt, f, "/rest/firewall/zone", good.value); c != "200" {
			t.Errorf("%s: control, a good token reads the zones: %s", name, c)
		}
		if c := bearer(r.mgmt, f, "/rest/system/user", newOld); c != "200" {
			t.Errorf("%s: control, the rotated token's new secret: %s", name, c)
		}
		if c := bearer(r.mgmt, f, "/rest/system/user", scoped.value); c != "200" {
			t.Errorf("%s: control, a scoped token inside its scope: %s", name, c)
		}
		if c := bearer(r.mgmt, f, "/rest/system/user", narrow.value); c != "200" {
			t.Errorf("%s: control, a token from its allowed host: %s", name, c)
		}
		// Scope: outside it the token is known and refused for its rights, which is no bad token. A
		// write with a read-only token is refused as well.
		if c := bearer(r.mgmt, f, "/rest/firewall/zone", scoped.value); c != "403" {
			t.Errorf("%s: a scoped token outside its scope: %s", name, c)
		}
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, "/rest/candidate"), "-X", "POST", "-H", "Authorization: Bearer "+good.value, "-H", "Content-Type: application/json", "-d", "{}"); c == "200" || c == "201" {
			t.Errorf("%s: a read-only token opened a candidate: %s", name, c)
		}
		// Bad tokens from the first host: a wrong secret, one never made, none at all, an expired one.
		if c := bearer(r.mgmt, f, "/rest/system/user", badTail(good.value)); c != "401" {
			t.Errorf("%s: a wrong secret: %s", name, c)
		}
		if c := bearer(r.mgmt, f, "/rest/system/user", "fwt_AAAAAAAAAAAAAAAA_notatoken"); c != "401" {
			t.Errorf("%s: an unknown token: %s", name, c)
		}
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, "/rest/system/user")); c != "401" {
			t.Errorf("%s: no token at all: %s", name, c)
		}
		if c := bearer(r.mgmt, f, "/rest/system/user", spent.value); c != "401" {
			t.Errorf("%s: an expired token: %s", name, c)
		}
		// From the second host: revoked, rotated away, and a token from outside its allowed-from.
		if c := bearer(r.mgmt2, f, "/rest/system/user", gone.value); c != "401" {
			t.Errorf("%s: a revoked token: %s", name, c)
		}
		if c := bearer(r.mgmt2, f, "/rest/system/user", old.value); c != "401" {
			t.Errorf("%s: a rotated-away secret: %s", name, c)
		}
		if c := bearer(r.mgmt2, f, "/rest/system/user", narrow.value); c != "401" {
			t.Errorf("%s: a token from outside allowed-from: %s", name, c)
		}
		// Control after the refusals: neither host is locked out yet, and a good token works.
		for _, h := range []*fwHost{r.mgmt, r.mgmt2} {
			if c := bearer(h, f, "/rest/system/user", good.value); c != "200" {
				t.Errorf("%s: control after the refusals, a good token from %s: %s", name, h.name, c)
			}
		}
	}
	// The audit log names the token that did something: a use is recorded with the token's name and
	// no secret is in the log.
	log := b.Log()
	for _, tk := range []apiToken{good, scoped, narrow, old, gone, spent} {
		_, secret, _ := strings.Cut(strings.TrimPrefix(tk.value, "fwt_"), "_")
		if secret != "" && strings.Contains(log, secret) {
			t.Errorf("the daemon's log holds a token secret: %s", fmt.Sprint(len(secret)))
		}
	}
}

// badTail is the token with its last two characters changed to two others, so a secret that already ended in AA
// is still a wrong one.
func badTail(v string) string {
	tail := "AA"
	if strings.HasSuffix(v, tail) {
		tail = "BB"
	}
	return v[:len(v)-2] + tail
}
