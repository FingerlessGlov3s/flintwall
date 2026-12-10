//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-MCP-2 (A-1565, A-5711): each service's own limits where web and api share one listener, the refusal of
// two handshakes on one port, and the per-token request rate, on the real stack: the real flintwalld, the
// real flintwall-web as its own uid, clients in other namespaces, IPv4 and IPv6. The expected results come
// from the values each row is given here, set to differ, never from the product's own checks; every refusal
// has its control.
func TestMCPLimitsOnTheRealStack(t *testing.T) {
	var tokA, tokB apiToken
	var hA, hB *fwHost
	r := newWebRig(t, func(x *Tx, r *webRig) {
		from := []string{"10.0.0.0/8", "2001:db8::/32"}
		// Two more sources, each on a /64 of its own: hA spends bad tokens, hB failed web logins.
		hA, hB = addHost(t, r.b, "mgmt2", 5), addHost(t, r.b, "mgmt3", 6)
		hA.addrRows(x)
		hB.addrRows(x)
		tokA = addToken(x, obj{"name": "busy", "user": "alice", "scope": []string{"/:read"}, "allowed-from": from, "expires": "30d"})
		tokB = addToken(x, obj{"name": "calm", "user": "alice", "scope": []string{"/:read"}, "allowed-from": from, "expires": "30d"})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}, "interfaces": []string{"mgmt0", "mgmt1", "mgmt2", "mgmt3"}})
		// The API on the web service's own port: one listener for both. The two login-rates differ.
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "mcp": true, "login-rate": 4})
		x.Set("/system/service/web", "", obj{"login-rate": 2})
	})
	b := r.b
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return b.Status("/system/service/api", "")["state"] == "running"
	})
	// The process takes the values on the reconcile pass (2 s here); they can't be probed without spending
	// failures, so wait it out. Were either service held to the other's, the counts below would be wrong.
	time.Sleep(8 * time.Second)
	u443 := func(h *fwHost, f family, path string) string { return webURL(h.gw(f), 443, path) }
	restCode := func(h *fwHost, url, tok string) (string, map[string]string, string) {
		return curlFull(h, url, "-H", "Authorization: Bearer "+tok)
	}

	// (a) one listener, each service its own login-rate. Status first: both say they share, and which
	// values hold.
	sw, sa := b.Status("/system/service/web", ""), b.Status("/system/service/api", "")
	t.Logf("shared: web shared-with %v login-rate %v accept %v; api shared-with %v login-rate %v accept %v", sw["shared-with"], sw["effective-login-rate"],
		sw["accept-max-connections"], sa["shared-with"], sa["effective-login-rate"], sa["accept-max-connections"])
	if sw["shared-with"] != "api" || sa["shared-with"] != "web" || sw["effective-login-rate"] != float64(2) || sa["effective-login-rate"] != float64(4) {
		t.Errorf("status on a shared port: web shared-with %v rate %v, api shared-with %v rate %v; want api/2 and web/4", sw["shared-with"], sw["effective-login-rate"], sa["shared-with"], sa["effective-login-rate"])
	}
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		// Controls: both sources are served on both paths before any failure.
		for _, h := range []*fwHost{hA, hB} {
			if c, _, _ := restCode(h, u443(h, f, "/rest/status"), tokB.value); c != "200" {
				t.Errorf("%s: control, %s before any failure: /rest/status on 443 %s", n, h.name, c)
			}
			if c, _, _ := mcpReqURL(h, u443(h, f, "/mcp"), tokB.value, "tools/list", nil, nil); c != "200" {
				t.Errorf("%s: control, %s before any failure: /mcp on 443 %s", n, h.name, c)
			}
		}
		// hA: four bad tokens, /rest/ and /mcp in turn, are all asked of the core (401): the API's
		// login-rate is 4, the web service's 2. The fifth, a good token, is refused on both paths.
		var codes []string
		for i := 0; i < 4; i++ {
			bad := "fwt_AAAAAAAAAAAAAAAA_rate" + fmt.Sprint(i)
			var c string
			if i%2 == 0 {
				c, _, _ = restCode(hA, u443(hA, f, "/rest/status"), bad)
			} else {
				c, _, _ = mcpReqURL(hA, u443(hA, f, "/mcp"), bad, "tools/list", nil, nil)
			}
			codes = append(codes, c)
		}
		if strings.Join(codes, " ") != "401 401 401 401" {
			t.Errorf("%s: four bad tokens on the shared listener answered %v, want 401 x4 (the API's login-rate is 4; the web service's 2 must not hold them)", n, codes)
		}
		cr, hr, br := restCode(hA, u443(hA, f, "/rest/status"), tokB.value)
		cm, hm, _ := mcpReqURL(hA, u443(hA, f, "/mcp"), tokB.value, "tools/list", nil, nil)
		if cr != "429" || cm != "429" || hr["retry-after"] != "60" || hm["retry-after"] != "60" || !strings.Contains(br, "Too many bad tokens") {
			t.Errorf("%s: hA after 4 bad tokens, a good one: /rest %s (%q), /mcp %s (%q), want 429 and Retry-After 60 on both: %.100s", n, cr, hr["retry-after"], cm, hm["retry-after"], br)
		}
		// hA's web logins are untouched by its bad tokens: two failures, then 429 (the web service's 2).
		var logins []string
		for i := 0; i < 3; i++ {
			c, _ := formLogin(hA, u443(hA, f, ""), "alice", "wrong-password")
			logins = append(logins, c)
		}
		if logins[0] == "429" || logins[1] == "429" || logins[2] != "429" {
			t.Errorf("%s: hA's web logins after its bad tokens: %v, want two failures then 429 (the web service's login-rate 2, counted apart)", n, logins)
		}
		// hB: web failures first; its tokens are then still served (each service's count is its own).
		logins = nil
		for i := 0; i < 3; i++ {
			c, _ := formLogin(hB, u443(hB, f, ""), "alice", "wrong-password")
			logins = append(logins, c)
		}
		if logins[0] == "429" || logins[1] == "429" || logins[2] != "429" {
			t.Errorf("%s: hB's web logins: %v, want two failures then 429", n, logins)
		}
		if c, _, _ := restCode(hB, u443(hB, f, "/rest/status"), tokB.value); c != "200" {
			t.Errorf("%s: hB, held by the web service's login-rate, was refused a good token on /rest: %s", n, c)
		}
		if c, _, _ := mcpReqURL(hB, u443(hB, f, "/mcp"), tokB.value, "tools/list", nil, nil); c != "200" {
			t.Errorf("%s: hB, held by the web service's login-rate, was refused a good token on /mcp: %s", n, c)
		}
		t.Logf("%s: bad tokens %v then good %s/%s; hA logins then; hB logins %v", n, codes, cr, cm, logins)
	}
	// Each service's refusals are counted for it: per family, hA's two refused good tokens on the API; hA's
	// and hB's third logins on the web service.
	eventually(t, 40*time.Second, "each service's refused-rate", func() bool {
		sw, sa = b.Status("/system/service/web", ""), b.Status("/system/service/api", "")
		return sw["refused-rate"] == float64(4) && sa["refused-rate"] == float64(4)
	})

	// (c) the per-token request rate: 6 a minute (one each 10 s), burst 2, on the shared listener.
	x := b.Begin()
	x.Set("/system/service/api", "", obj{"token-request-rate": 6, "token-request-burst": 2})
	x.Commit()
	limited := 0
	var firstTrip, v6Trip, lastReq time.Time
	trip := func(f family, n string) {
		t.Helper()
		for i := 0; i < 2; i++ {
			if c, _, _ := restCode(r.mgmt, u443(r.mgmt, f, "/rest/status"), tokA.value); c != "200" {
				t.Errorf("%s: request %d within the burst of 2: %s", n, i+1, c)
			}
		}
		cr, hr, br := restCode(r.mgmt, u443(r.mgmt, f, "/rest/status"), tokA.value)
		cm, hm, _ := mcpReqURL(r.mgmt, u443(r.mgmt, f, "/mcp"), tokA.value, "tools/list", nil, nil)
		ra, _ := strconv.Atoi(hr["retry-after"])
		rm, _ := strconv.Atoi(hm["retry-after"])
		t.Logf("%s: over the burst: /rest %s Retry-After %q, /mcp %s Retry-After %q", n, cr, hr["retry-after"], cm, hm["retry-after"])
		if cr != "429" || cm != "429" || ra < 1 || ra > 10 || rm < 1 || rm > 10 || !strings.Contains(br, "E-TOKEN-10") {
			t.Errorf("%s: over the token's rate: /rest %s (%q), /mcp %s (%q), want 429 with Retry-After of 1 to 10 s on both: %.120s", n, cr, hr["retry-after"], cm, hm["retry-after"], br)
		}
		limited += 2
		if firstTrip.IsZero() {
			firstTrip = time.Now()
		}
		if f == ipv6 && v6Trip.IsZero() {
			v6Trip = time.Now()
		}
	}
	for k, f := range fams {
		n := f.pick("IPv4", "IPv6")
		if k > 0 {
			time.Sleep(21 * time.Second) // the bucket full again: two at 10 s each
		}
		trip(f, n)
		// Four more over it from the same source: a rate refusal is no bad token, so the API's login-rate
		// of 4 is not spent by them, and another token from the same source is served (the control).
		for i := 0; i < 4; i++ {
			if c, _, _ := restCode(r.mgmt, u443(r.mgmt, f, "/rest/status"), tokA.value); c == "429" {
				limited++
			}
		}
		if c, _, _ := restCode(r.mgmt, u443(r.mgmt, f, "/rest/status"), tokB.value); c != "200" {
			t.Errorf("%s: another token from the same source, after the first's 6 refusals: %s", n, c)
		}
		if c, _, _ := mcpReqURL(r.mgmt, u443(r.mgmt, f, "/mcp"), tokB.value, "tools/list", nil, nil); c != "200" {
			t.Errorf("%s: another token on /mcp: %s", n, c)
		}
		// After the window the same token is served again.
		time.Sleep(11 * time.Second)
		lastReq = time.Now()
		if c, _, _ := restCode(r.mgmt, u443(r.mgmt, f, "/rest/status"), tokA.value); c != "200" {
			t.Errorf("%s: the same token after the window: %s", n, c)
		}
	}
	auditEntries := func() []string {
		data, _ := json.Marshal(b.Get("/rest/audit?limit=500")["entries"])
		var log []struct {
			Event, User, Via, Result, Detail string
			Token                            string `json:"token-name"`
			Source                           string `json:"source-address"`
		}
		json.Unmarshal(data, &log)
		var out []string
		for _, e := range log {
			if e.Event == "token.rate-limited" {
				if e.Token != "alice/busy" || e.Via != "api" || e.Result != "denied" {
					t.Errorf("a token.rate-limited entry: %+v", e)
				}
				out = append(out, e.Source+" | "+e.Detail)
			}
			if e.Event == "token.refused" && e.Token == "alice/busy" {
				t.Errorf("a rate refusal was audited as a refused token: %+v", e)
			}
		}
		return out
	}
	if since := time.Since(firstTrip); since < time.Minute {
		if es := auditEntries(); len(es) != 2 {
			t.Errorf("%s after the first trip, both families tripped: %d token.rate-limited entries, want 2, one for each source: %q", since.Round(time.Second), len(es), es)
		}
	} else {
		t.Logf("the families' trips were %s apart: the once-a-minute check before the minute is skipped", since.Round(time.Second))
	}
	// A minute after the IPv6 source's first entry, a trip from it is audited again, naming the ones left out.
	// The bucket full again too (two at 10 s each since the last request).
	time.Sleep(max(time.Until(v6Trip.Add(62*time.Second)), time.Until(lastReq.Add(21*time.Second))))
	trip(ipv6, "IPv6, a minute later")
	if es := auditEntries(); len(es) != 3 || !strings.Contains(strings.Join(es, " "), "more refused") {
		t.Errorf("token.rate-limited entries a minute later: %q, want 3, the third counting the ones left out", es)
	}
	st := b.Get("/rest/system/user/api-token/" + tokA.id + "/status")
	sa = b.Status("/system/service/api", "")
	t.Logf("counters: token rate-limited-requests %v last %v refused-uses %v; api refused-token-rate %v", st["rate-limited-requests"], st["last-rate-limited-at"], st["refused-uses"], sa["refused-token-rate"])
	if st["rate-limited-requests"] != float64(limited) || st["last-rate-limited-at"] == nil || sa["refused-token-rate"] != float64(limited) {
		t.Errorf("counters: token %v, api %v, want %d on both", st["rate-limited-requests"], sa["refused-token-rate"], limited)
	}
	if v, ok := st["refused-uses"]; ok && v != float64(0) {
		t.Errorf("rate refusals were counted as refused uses: %v", v)
	}
	if stB := b.Get("/rest/system/user/api-token/" + tokB.id + "/status"); stB["rate-limited-requests"] != float64(0) {
		t.Errorf("the calm token shows %v rate-limited requests", stB["rate-limited-requests"])
	}

	// (b) two handshakes on one port are refused, naming both values; the fix the message names (a port of
	// its own) is taken, and then each socket makes its own handshake.
	x = b.Begin()
	x.Set("/system/service/api", "", obj{"tls-version": "1.3", "token-request-rate": 6000, "token-request-burst": 1000})
	rep := x.commitAcked()
	if rep.Status != "rejected" || !strings.Contains(rep.raw, "E-WEB-13") || !strings.Contains(rep.raw, "1.2") || !strings.Contains(rep.raw, "1.3") {
		t.Fatalf("tls-version 1.3 on the api sharing web's port (1.2): %s, want rejected with E-WEB-13 naming both values:\n%s", rep.Status, rep.raw)
	}
	x.Discard()
	x = b.Begin()
	x.Set("/system/service/api", "", obj{"tls-version": "1.3", "port": apiPort, "token-request-rate": 6000, "token-request-burst": 1000})
	x.Commit()
	eventually(t, 40*time.Second, "the API's own port answers", func() bool {
		c, _ := get(r.mgmt, webURL(r.mgmt.gw(ipv4), apiPort, "/rest/status"), "-H", "Authorization: Bearer "+tokB.value)
		return c == "200"
	})
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		auth := []string{"-H", "Authorization: Bearer " + tokB.value}
		c12, _ := get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, "/rest/status"), append(auth, "--tls-max", "1.2")...)
		c13, _ := get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, "/rest/status"), append(auth, "--tlsv1.3")...)
		w12, _ := get(r.mgmt, u443(r.mgmt, f, "/login"), "--tls-max", "1.2")
		t.Logf("%s: api port TLS 1.2 %s, TLS 1.3 %s; web port TLS 1.2 %s", n, c12, c13, w12)
		if c12 != "000" {
			t.Errorf("%s: the API's own port took a TLS 1.2 handshake (%s); its tls-version is 1.3", n, c12)
		}
		if c13 != "200" || w12 != "200" {
			t.Errorf("%s: controls: the API's port with TLS 1.3 %s, the web port with TLS 1.2 %s, want 200 on both", n, c13, w12)
		}
	}
	sw, sa = b.Status("/system/service/web", ""), b.Status("/system/service/api", "")
	if _, ok := sa["shared-with"]; ok || sa["effective-tls-version"] != "1.3" || sw["effective-tls-version"] != "1.2" {
		t.Errorf("status on separate ports: api shared-with %v tls %v, web tls %v", sa["shared-with"], sa["effective-tls-version"], sw["effective-tls-version"])
	}

	// (d) the REST 401 asks for a bearer token, as /mcp's does, and clear-lockouts lifts the token lockout of a
	// source, on both families. The control is the good token served before and after. The API is on its own port
	// now, with a login-rate high enough that the core's lockout (5 refused uses) is what holds the source.
	x = b.Begin()
	x.Set("/system/service/api", "", obj{"login-rate": 100})
	x.Commit()
	time.Sleep(8 * time.Second)
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		url := webURL(hB.gw(f), apiPort, "/rest/status")
		if c, h, _ := curlFull(hB, url, "-H", "Authorization: Bearer "+tokB.value); c != "200" || h["www-authenticate"] != "" {
			t.Errorf("%s: control, the good token on the API's port: %s, WWW-Authenticate %q, want 200 and none", n, c, h["www-authenticate"])
		}
		c, h, _ := curlFull(hB, url, "-H", "Authorization: Bearer fwt_AAAAAAAAAAAAAAAA_"+strings.Repeat("A", 43))
		if c != "401" || h["www-authenticate"] != "Bearer" {
			t.Errorf("%s: a bad token on /rest: %s, WWW-Authenticate %q, want 401 and Bearer", n, c, h["www-authenticate"])
		}
		for i := 0; i < 6; i++ {
			curlFull(hB, url, "-H", "Authorization: Bearer fwt_AAAAAAAAAAAAAAAA_"+strings.Repeat("A", 43))
		}
		if c, _, _ := curlFull(hB, url, "-H", "Authorization: Bearer "+tokB.value); c != "401" {
			t.Errorf("%s: the good token from a source with 7 refused uses: %s, want 401 (locked out)", n, c)
		}
		out := b.Action("/rest/system/user/settings/action/clear-lockouts", obj{})
		t.Logf("%s: clear-lockouts: %v", n, out)
		if v, _ := out["cleared-token-sources"].(float64); v < 1 {
			t.Errorf("%s: clear-lockouts cleared %v token sources, want at least 1: %v", n, out["cleared-token-sources"], out)
		}
		if c, _, _ := curlFull(hB, url, "-H", "Authorization: Bearer "+tokB.value); c != "200" {
			t.Errorf("%s: the good token after clear-lockouts: %s, want 200", n, c)
		}
	}
}
