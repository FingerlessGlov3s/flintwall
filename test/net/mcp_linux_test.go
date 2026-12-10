//go:build linux

package nettest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// T-MCP-1: the MCP endpoint on the real stack: the real flintwalld, the real flintwall-web as its own
// uid, the API service on its port, clients in other namespaces on both families, and the official
// SDK's client (test/mcpconform/cmd/mcpclient, built by test/lab/run-net-tests.sh) as the oracle for
// what a real MCP client sees. The expected results come from the policy each token and each setting is
// given, not from the product's own checks. Every refusal has its control: the same request with the
// good token from the same place, or the same request once the setting is on, is served. What a change
// did is read back from the box's running configuration and from the kernel (ip), never from the reply.

const mcpProto = "2026-07-28"

func mcpURL(h *fwHost, f family) string { return webURL(h.gw(f), apiPort, "/mcp") }

// curlFull is curl from a host: the status code, the response headers (lower-cased names) and the body.
func curlFull(h *fwHost, url string, args ...string) (code string, hdr map[string]string, body string) {
	hf := filepath.Join(os.TempDir(), fmt.Sprintf("mcphdr-%d", time.Now().UnixNano()))
	defer os.Remove(hf)
	a := append([]string{"-sk", "--max-time", "6", "-D", hf, "-o", "/dev/stdout", "-w", "\n%{http_code}"}, args...)
	out, _ := h.ns.Try("curl", append(a, url)...)
	hdr = map[string]string{}
	if data, err := os.ReadFile(hf); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok {
				hdr[strings.ToLower(k)] = strings.TrimSpace(v)
			}
		}
	}
	i := strings.LastIndex(out, "\n")
	if i < 0 {
		return "000", hdr, ""
	}
	return strings.TrimSpace(out[i+1:]), hdr, out[:i]
}

// mcpReq is one JSON-RPC request with the headers a conforming client sends, by curl, so a header can be
// wrong on purpose. extra are further curl arguments (-H lines).
func mcpReq(h *fwHost, f family, token, method string, params map[string]any, caps map[string]any, extra ...string) (string, map[string]string, string) {
	return mcpReqURL(h, mcpURL(h, f), token, method, params, caps, extra...)
}

// mcpReqURL is mcpReq to a URL of the caller's choosing, such as one over a link-local address.
func mcpReqURL(h *fwHost, url, token, method string, params map[string]any, caps map[string]any, extra ...string) (string, map[string]string, string) {
	if params == nil {
		params = map[string]any{}
	}
	if caps == nil {
		caps = map[string]any{}
	}
	params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": mcpProto, "io.modelcontextprotocol/clientCapabilities": caps}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	args := []string{"-X", "POST", "-H", "Content-Type: application/json", "-H", "Accept: application/json, text/event-stream",
		"-H", "MCP-Protocol-Version: " + mcpProto, "-H", "Mcp-Method: " + method, "-d", string(body)}
	if name, ok := params["name"].(string); ok && method == "tools/call" {
		args = append(args, "-H", "Mcp-Name: =?base64?"+base64.StdEncoding.EncodeToString([]byte(name))+"?=")
	}
	if token != "" {
		args = append(args, "-H", "Authorization: Bearer "+token)
	}
	return curlFull(h, url, append(args, extra...)...)
}

// mcpList is tools/list by curl: the status and the tool names.
func mcpList(h *fwHost, f family, token string) (string, []string) {
	code, _, body := mcpReq(h, f, token, "tools/list", nil, nil)
	var r struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	json.Unmarshal([]byte(body), &r)
	var names []string
	for _, t := range r.Result.Tools {
		names = append(names, t.Name)
	}
	return code, names
}

// sdk runs the SDK-based oracle in the host's namespace against the box.
func mcpSDK(t *testing.T, h *fwHost, f family, token, answer string, args ...string) map[string]any {
	t.Helper()
	bin := filepath.Join(os.Getenv("FLINTWALL_BIN"), "mcpclient")
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("this needs mcpclient in FLINTWALL_BIN, as test/lab/run-net-tests.sh builds it: %v", err)
	}
	a := append([]string{"-url", mcpURL(h, f), "-token", token, "-answer", answer}, args...)
	out, _ := h.ns.Try(bin, a...)
	i, j := strings.Index(out, "{"), strings.LastIndex(out, "}")
	var m map[string]any
	if i < 0 || j < i || json.Unmarshal([]byte(out[i:j+1]), &m) != nil {
		t.Fatalf("mcpclient %v: no JSON answer: %s", args, out)
	}
	if e, ok := m["error"]; ok {
		t.Fatalf("mcpclient %v: %v", args, e)
	}
	return m
}

func mcpSub(m map[string]any, k string) map[string]any {
	v, _ := m[k].(map[string]any)
	if v == nil {
		return map[string]any{}
	}
	return v
}

func mcpIsErr(m map[string]any) bool {
	if _, ok := m["rpc-error"]; ok {
		return true
	}
	b, _ := m["is-error"].(bool)
	return b
}

// mcpRowHas is whether a collection in the box's running configuration holds a row whose address is a.
func mcpRowHas(b *Box, path, a string) bool {
	for _, r := range b.Rows(path) {
		if fmt.Sprint(r["address"]) == a {
			return true
		}
	}
	return false
}

// mcpKernelHas reads the interface from the kernel with ip itself.
func mcpKernelHas(b *Box, f family, dev, a string) bool {
	out, _ := b.NS.Try("ip", f.flag, "-o", "addr", "show", "dev", dev)
	for _, fld := range strings.Fields(out) {
		if fld == a {
			return true
		}
	}
	return false
}

func TestMCPOnTheRealStack(t *testing.T) {
	var full, ro, narrow apiToken
	var lockA, lockB, rateA, rateB *fwHost
	r := newWebRig(t, func(x *Tx, r *webRig) {
		from := []string{"10.0.0.0/8", "2001:db8::/32"}
		// Two more sources in the management zone, each on a /64 of its own, to be locked out.
		lockA, lockB = addHost(t, r.b, "mgmt2", 5), addHost(t, r.b, "mgmt3", 6)
		// The interface the staged changes put addresses on: outside every zone, so they touch no management.
		x.Add("/interface/loopback", obj{"name": "mcp0"})
		lockA.addrRows(x)
		lockB.addrRows(x)
		// Two more for the web process's own rate limit (i), which must trip before the core's lockout.
		rateA, rateB = addHost(t, r.b, "mgmt4", 7), addHost(t, r.b, "mgmt5", 8)
		rateA.addrRows(x)
		rateB.addrRows(x)
		full = addToken(x, obj{"name": "full", "user": "alice", "scope": []string{"/:read,write"}, "permissions": []string{"commit"}, "allowed-from": from, "expires": "30d"})
		ro = addToken(x, obj{"name": "ro", "user": "alice", "scope": []string{"/:read"}, "allowed-from": from, "expires": "30d"})
		narrow = addToken(x, obj{"name": "narrow", "user": "alice", "scope": []string{"/:read,write"}, "permissions": []string{"commit"},
			"allowed-from": []string{r.mgmt.addr4 + "/32", r.mgmt.addr6 + "/128"}, "expires": "30d"})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}, "interfaces": []string{"mgmt0", "mgmt1", "mgmt2", "mgmt3", "mgmt4", "mgmt5"}})
		// The API service on, mcp left at its default.
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort})
	})
	b := r.b
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return b.Status("/system/service/api", "")["state"] == "running"
	})
	setMCP := func(on bool) {
		t.Helper()
		x := b.Begin()
		x.Set("/system/service/api", "", obj{"mcp": on})
		x.Commit()
		// A field at its default (off) is left out of a read.
		if got, _ := b.Get("/rest/system/service/api")["mcp"].(bool); got != on {
			t.Fatalf("after the commit, the running configuration holds mcp %v, want %v", got, on)
		}
	}
	waitMCP := func(h *fwHost, wantCode string) {
		t.Helper()
		eventually(t, 40*time.Second, "/mcp answers "+wantCode+" on both families", func() bool {
			for _, f := range fams {
				if c, _ := mcpList(h, f, full.value); c != wantCode {
					return false
				}
			}
			return true
		})
	}

	// (a) mcp off, the default: the path does not exist. The REST API with the same token is the control.
	if v, _ := b.Get("/rest/system/service/api")["mcp"].(bool); v {
		t.Fatalf("the api service's mcp should read false by default: %v", b.Get("/rest/system/service/api")["mcp"])
	}
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		for name, tok := range map[string]string{"full": full.value, "read-only": ro.value, "bad": "fwt_AAAAAAAAAAAAAAAA_notatoken", "none": ""} {
			if c, _, body := mcpReq(r.mgmt, f, tok, "tools/list", nil, nil); c != "404" || strings.Contains(body, "tools") {
				t.Errorf("%s, mcp off, %s token: POST /mcp %s %.80s, want 404 and nothing about tools", n, name, c, body)
			}
		}
		if c, _, _ := curlFull(r.mgmt, mcpURL(r.mgmt, f), "-X", "GET", "-H", "Authorization: Bearer "+full.value); c != "404" {
			t.Errorf("%s, mcp off: GET /mcp %s, want 404", n, c)
		}
		if c := bearer(r.mgmt, f, "/rest/status", full.value); c != "200" {
			t.Errorf("%s, control: /rest/status with the same token while mcp is off: %s", n, c)
		}
	}

	// (b) enable it through a commit: the same token now gets a valid MCP answer.
	setMCP(true)
	waitMCP(r.mgmt, "200")
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		_, names := mcpList(r.mgmt, f, full.value)
		for _, want := range []string{"fw_status", "fw_set", "fw_add", "fw_commit", "fw_diff", "fw_candidate_create"} {
			if !slices.Contains(names, want) {
				t.Errorf("%s: tools/list for the full token lacks %s: %v", n, want, names)
			}
		}
	}

	var revs []string // the running revision after each confirmed commit, from the box's own socket
	// (c) the SDK's client, on each family: discover, list, status, then the staged flow.
	for k, f := range fams {
		n := f.pick("IPv4", "IPv6")
		info := mcpSDK(t, r.mgmt, f, full.value, "none", "info")
		tools, _ := info["tools"].([]any)
		if info["protocol"] != mcpProto || info["server"] != "flintwall" || len(tools) < 20 {
			t.Errorf("%s: the SDK client's discover: %v", n, info)
		}
		st := mcpSDK(t, r.mgmt, f, full.value, "none", "call", "fw_status", "{}")
		if mcpIsErr(st) {
			t.Errorf("%s: fw_status: %v", n, st)
		}
		// fw_status's running revision is the one the box's own socket reports.
		want := fmt.Sprint(b.Get("/rest/status")["running"])
		if got := fmt.Sprint(mcpSub(st, "structured")["running"]); want == "<nil>" || got != want {
			t.Errorf("%s: fw_status says running %s, the box says %s", n, got, want)
		}
		v4 := func(base int) string { return fmt.Sprintf("198.51.100.%d/32", base+k) }
		v6 := func(base int) string { return fmt.Sprintf("2001:db8:%d::1/128", base+k) }
		rows := func(base int) string {
			return fmt.Sprintf(`{"message":"mcp lab","rows":[{"path":"/ip/address","fields":{"address":%q,"interface":"mcp0"}},{"path":"/ipv6/address","fields":{"address":%q,"interface":"mcp0","no-dad":true}}]}`, v4(base), v6(base))
		}
		present := func(base int) (cfg4, cfg6, kern4, kern6 bool) {
			return mcpRowHas(b, "/rest/ip/address", v4(base)), mcpRowHas(b, "/rest/ipv6/address", v6(base)),
				mcpKernelHas(b, ipv4, "mcp0", v4(base)), mcpKernelHas(b, ipv6, "mcp0", v6(base))
		}
		absent := func(what string, base int) {
			t.Helper()
			if a, bb, c, d := present(base); a || bb || c || d {
				t.Errorf("%s: %s: the change is in the box (config %v %v, kernel %v %v)", n, what, a, bb, c, d)
			}
		}
		// Declined: asked once, nothing applied, dry run asked nobody and applied nothing.
		dec := mcpSDK(t, r.mgmt, f, full.value, "decline", "flow", rows(80))
		if !strings.Contains(fmt.Sprint(mcpSub(dec, "diff")["text"]), v4(80)) || !strings.Contains(fmt.Sprint(mcpSub(dec, "diff")["text"]), "2001:db8:") {
			t.Errorf("%s: fw_diff does not show the staged rows: %v", n, mcpSub(dec, "diff"))
		}
		if mcpIsErr(mcpSub(dec, "dry-run")) || dec["asked-after-dry-run"] != float64(0) {
			t.Errorf("%s: dry-run: %v, asked %v", n, mcpSub(dec, "dry-run"), dec["asked-after-dry-run"])
		}
		absent("after the dry run only", 80)
		if !mcpIsErr(mcpSub(dec, "commit")) || dec["asked"] != float64(1) || !strings.Contains(fmt.Sprint(mcpSub(dec, "commit")["text"]), "declined") {
			t.Errorf("%s: a declined commit: asked %v, %v", n, dec["asked"], mcpSub(dec, "commit"))
		}
		if !strings.Contains(fmt.Sprint(dec["shown"]), v4(80)) {
			t.Errorf("%s: the user was not shown the change they were asked about: %q", n, dec["shown"])
		}
		absent("declined", 80)
		// Accepted without ticking confirm: nothing either (control for the landing below).
		unt := mcpSDK(t, r.mgmt, f, full.value, "unticked", "-candidate", fmt.Sprint(dec["candidate"]), "flow", "{}")
		if !mcpIsErr(mcpSub(unt, "commit")) {
			t.Errorf("%s: accept without confirm: %v", n, mcpSub(unt, "commit"))
		}
		absent("accepted with the box unticked", 80)
		// A client that cannot ask the user stages only.
		non := mcpSDK(t, r.mgmt, f, full.value, "none", "flow", rows(90))
		if !mcpIsErr(mcpSub(non, "commit")) {
			t.Errorf("%s: a client that cannot ask committed: %v", n, mcpSub(non, "commit"))
		}
		absent("a client without elicitation", 90)
		// Accepted and ticked: lands, and the box says so in its own words.
		acc := mcpSDK(t, r.mgmt, f, full.value, "accept", "flow", rows(70))
		if mcpIsErr(mcpSub(acc, "commit")) || acc["asked"] != float64(1) {
			t.Fatalf("%s: the confirmed commit: asked %v, %v", n, acc["asked"], mcpSub(acc, "commit"))
		}
		revs = append(revs, fmt.Sprint(b.Get("/rest/status")["running"]))
		a, bb, c, d := present(70)
		if !a || !bb || !c || !d {
			t.Errorf("%s: the confirmed commit did not land: config %v %v, kernel %v %v", n, a, bb, c, d)
		}
		// The earlier attempts are still not in the box after the landing.
		absent("still, after another commit", 80)
		absent("still, after another commit (no elicitation)", 90)
	}

	// (d) a read-only token: the write tools are hidden and refused; the full token can (controls above).
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		_, fullNames := mcpList(r.mgmt, f, full.value)
		code, roNames := mcpList(r.mgmt, f, ro.value)
		if code != "200" || !slices.Contains(roNames, "fw_status") || len(roNames) >= len(fullNames) {
			t.Errorf("%s: the read-only token's tools: %s %v (full has %d)", n, code, roNames, len(fullNames))
		}
		for _, hidden := range []string{"fw_set", "fw_add", "fw_commit", "fw_candidate_create", "fw_delete"} {
			if slices.Contains(roNames, hidden) {
				t.Errorf("%s: the read-only token sees %s", n, hidden)
			}
			if !slices.Contains(fullNames, hidden) {
				t.Errorf("%s: control: the full token lacks %s", n, hidden)
			}
		}
		if s := mcpSDK(t, r.mgmt, f, ro.value, "accept", "call", "fw_status", "{}"); mcpIsErr(s) {
			t.Errorf("%s: control: the read-only token's fw_status: %v", n, s)
		}
		for tool, args := range map[string]string{"fw_candidate_create": "{}", "fw_set": `{"candidate":"x","path":"/ip/address","selector":"a","fields":{}}`, "fw_commit": `{"candidate":"x"}`} {
			res := mcpSDK(t, r.mgmt, f, ro.value, "accept", "call", tool, args)
			if !mcpIsErr(res) || !strings.Contains(fmt.Sprint(res["rpc-error"]), "unknown tool") {
				t.Errorf("%s: the read-only token's %s: %v, want it refused as an unknown tool", n, tool, res)
			}
		}
		// Control for the same refusal: the REST API refuses the same token a candidate too.
		if c, _ := get(r.mgmt, webURL(r.mgmt.gw(f), apiPort, "/rest/candidate"), "-X", "POST", "-H", "Authorization: Bearer "+ro.value, "-H", "Content-Type: application/json", "-d", "{}"); c != "403" {
			t.Errorf("%s: REST, a read-only token's POST /rest/candidate: %s, want 403", n, c)
		}
	}

	// (e) bad token, no token, wrong Host, cross-site Origin: each refused, with the right control.
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		for name, tok := range map[string]string{"a bad token": "fwt_AAAAAAAAAAAAAAAA_notatoken", "no token": "", "a wrong secret": badTail(full.value)} {
			c, hdr, _ := mcpReq(r.mgmt2, f, tok, "tools/list", nil, nil)
			if c != "401" || !strings.HasPrefix(hdr["www-authenticate"], "Bearer") {
				t.Errorf("%s: %s: %s, WWW-Authenticate %q, want 401 and Bearer", n, name, c, hdr["www-authenticate"])
			}
		}
		if c, _, _ := mcpReq(r.mgmt2, f, full.value, "tools/list", nil, nil); c != "200" {
			t.Errorf("%s: control: the good token from the same source: %s", n, c)
		}
		if c, _, _ := mcpReq(r.mgmt, f, full.value, "tools/list", nil, nil, "-H", "Host: evil.example"); c != "421" {
			t.Errorf("%s: a Host the box does not own: %s, want 421", n, c)
		}
		for _, o := range [][]string{{"-H", "Origin: https://evil.example"}, {"-H", "Sec-Fetch-Site: cross-site"}} {
			if c, _, _ := mcpReq(r.mgmt, f, full.value, "tools/list", nil, nil, o...); c != "403" {
				t.Errorf("%s: %v: %s, want 403", n, o, c)
			}
		}
		if c, _, _ := mcpReq(r.mgmt, f, full.value, "tools/list", nil, nil, "-H", "Sec-Fetch-Site: same-origin"); c != "200" {
			t.Errorf("%s: control: the right origin: %s", n, c)
		}
	}
	// Repeated bad tokens lock the source, with the REST API's own lockout: lockA fails on /mcp, lockB on
	// /rest/, and each is then refused on both paths, with the same answer, even with a good token. The
	// controls: both are served before, and a source that failed nothing still is after.
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		for _, h := range []*fwHost{lockA, lockB} {
			if c, _, _ := mcpReq(h, f, full.value, "tools/list", nil, nil); c != "200" {
				t.Errorf("%s: control, %s before any failure: /mcp %s", n, h.name, c)
			}
			if c := bearer(h, f, "/rest/status", full.value); c != "200" {
				t.Errorf("%s: control, %s before any failure: /rest/status %s", n, h.name, c)
			}
		}
		var codesA, codesB []string
		for i := 0; i < 6; i++ {
			c, _, _ := mcpReq(lockA, f, "fwt_AAAAAAAAAAAAAAAA_bad"+fmt.Sprint(i), "tools/list", nil, nil)
			codesA = append(codesA, c)
			codesB = append(codesB, bearer(lockB, f, "/rest/status", "fwt_AAAAAAAAAAAAAAAA_bad"+fmt.Sprint(i)))
		}
		t.Logf("%s: bad tokens, /mcp from lockA: %v; /rest/status from lockB: %v", n, codesA, codesB)
		for _, h := range []*fwHost{lockA, lockB} {
			cm, _, _ := mcpReq(h, f, full.value, "tools/list", nil, nil)
			cr := bearer(h, f, "/rest/status", full.value)
			t.Logf("%s: locked %s, good token: /mcp %s, /rest/status %s", n, h.name, cm, cr)
			if cm == "200" || cr == "200" {
				t.Errorf("%s: %s, locked out, was served with a good token: /mcp %s, /rest/status %s", n, h.name, cm, cr)
			}
			if cm != cr {
				t.Errorf("%s: %s: /mcp answers a locked source with %s, /rest/ with %s: they should match", n, h.name, cm, cr)
			}
		}
		if c, _, _ := mcpReq(r.mgmt, f, full.value, "tools/list", nil, nil); c != "200" {
			t.Errorf("%s: control: another source after the lockouts: %s", n, c)
		}
	}

	// (f) allowed-from. A token whose own allowed-from lacks the source is refused on both paths; then the
	// service's allowed-from, which the firewall's management row follows, drops the packets.
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		if c, _, _ := mcpReq(r.mgmt, f, narrow.value, "tools/list", nil, nil); c != "200" {
			t.Errorf("%s: control: the narrow token from its own host: %s", n, c)
		}
		if c, _, _ := mcpReq(r.mgmt2, f, narrow.value, "tools/list", nil, nil); c != "401" {
			t.Errorf("%s: a token from outside its allowed-from: /mcp %s, want 401", n, c)
		}
		if c := bearer(r.mgmt2, f, "/rest/status", narrow.value); c != "401" {
			t.Errorf("%s: a token from outside its allowed-from: /rest/status %s, want 401", n, c)
		}
	}
	x := b.Begin()
	x.Set("/system/service/api", "", obj{"allowed-from": []string{r.mgmt.addr4 + "/32", r.mgmt.addr6 + "/128"}})
	x.Commit()
	eventually(t, 40*time.Second, "the API service's allowed-from reaches the firewall", func() bool {
		c, _ := mcpList(r.mgmt2, ipv4, full.value)
		return c == "000"
	})
	pre, _ := b.Status("/system/service/api", "")["effective-prefixes"].([]any)
	if len(pre) != 2 || fmt.Sprint(pre[0]) != r.mgmt.addr4+"/32" && fmt.Sprint(pre[1]) != r.mgmt.addr4+"/32" {
		t.Errorf("the service's effective prefixes read back as %v", pre)
	}
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		for _, h := range []*fwHost{r.mgmt2, lockA} {
			if c, _, _ := mcpReq(h, f, full.value, "tools/list", nil, nil); c != "000" {
				t.Errorf("%s: %s, outside the service's allowed-from: /mcp %s, want no answer", n, h.name, c)
			}
			if c := bearer(h, f, "/rest/status", full.value); c != "000" {
				t.Errorf("%s: %s, outside the service's allowed-from: /rest/status %s, want no answer", n, h.name, c)
			}
		}
		if c, _, _ := mcpReq(r.mgmt, f, full.value, "tools/list", nil, nil); c != "200" {
			t.Errorf("%s: control: inside the service's allowed-from: /mcp %s", n, c)
		}
	}
	x = b.Begin()
	x.Set("/system/service/api", "", obj{"allowed-from": []string{}})
	x.Commit()
	eventually(t, 40*time.Second, "the allowed-from is lifted", func() bool {
		c, _ := mcpList(r.mgmt2, ipv4, full.value)
		c6, _ := mcpList(r.mgmt2, ipv6, full.value)
		return c == "200" && c6 == "200"
	})

	// (g) the audit log names the token, the channel and the source of what was committed, and verifies.
	entries := b.Get("/rest/audit?limit=500")["entries"]
	data, _ := json.Marshal(entries)
	var log []struct {
		User, Via, Event, Path, Field, Result, Detail string
		Token                                         string `json:"token-name"`
		Source                                        string `json:"source-address"`
		New                                           string `json:"new-value"`
		Commit                                        int    `json:"commit-id"`
	}
	json.Unmarshal(data, &log)
	// Each confirmed commit is one commit.applied entry with that revision, by the token (shown as user/token),
	// via api, from the client's own address; a declined, unticked or unasked one started no commit at all.
	for k, f := range fams {
		src := r.mgmt.addr(f)
		found := false
		for _, e := range log {
			if e.Event == "commit.applied" && e.Via == "api" && e.Token == "alice/full" && e.User == "alice" && e.Source == src && e.Result == "success" && fmt.Sprint(e.Commit) == revs[k] {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the audit log has no commit.applied for revision %s by alice/full, via api, from %s", f.pick("IPv4", "IPv6"), revs[k], src)
		}
	}
	started := 0
	for _, e := range log {
		if e.Event == "commit.start" && e.Token == "alice/full" {
			started++
			if e.Via != "api" || e.Detail != "mcp lab" {
				t.Errorf("a commit started by the token: %+v", e)
			}
		}
	}
	if started != 2 {
		t.Errorf("the token started %d commits, want 2 (the two confirmed ones: nothing declined, unticked or unasked reached the commit)", started)
	}
	// A refused bad token is in the log too, with the source and no token name.
	refused := map[string]bool{}
	for _, e := range log {
		if e.Event == "token.refused" && e.Via == "api" && e.Result == "denied" {
			refused[e.Source] = true
		}
	}
	for _, a := range []string{r.mgmt2.addr4, r.mgmt2.addr6, lockA.addr4, lockA.addr6} {
		if !refused[a] {
			t.Errorf("no token.refused entry for a bad token from %s", a)
		}
	}
	if v := b.Get("/rest/audit/verify"); v["ok"] != true {
		t.Errorf("audit verify: %v", v)
	}
	if secret := strings.TrimPrefix(full.value, "fwt_"); strings.Contains(string(data), secret[strings.Index(secret, "_")+1:]) || strings.Contains(b.Log(), secret[strings.Index(secret, "_")+1:]) {
		t.Error("a token secret is in the audit log or the daemon's log")
	}

	// (i) the web process's own rate limit (login-rate: bad bearer tokens per source per minute before the rest
	// are refused unchecked, with 429 and Retry-After), reached before the core's lockout (5 failures): the
	// api service is given login-rate 3 (bad tokens are held to the api service's own, A-1565), so the fourth
	// request is refused by the web process without asking the core. rateA fails on /mcp and rateB on /rest/status; each is then refused with a good token on BOTH
	// paths (one limiter), with a 429 whose body is the web process's own words, not the core's 401. The
	// controls: both are served before, a source that failed nothing is served after, and the same request
	// over the limit is refused by REST exactly as by /mcp.
	x = b.Begin()
	x.Set("/system/service/api", "", obj{"login-rate": 3})
	x.Commit()
	if got, _ := b.Get("/rest/system/service/api")["login-rate"].(float64); got != 3 {
		t.Fatalf("the running configuration holds login-rate %v, want 3", b.Get("/rest/system/service/api")["login-rate"])
	}
	// The web process picks the setting up on the reconcile pass (2 s here). It cannot be probed without
	// spending failures, so wait it out; if it were still the old rate, the four-request check below fails.
	time.Sleep(8 * time.Second)
	for _, f := range fams {
		n := f.pick("IPv4", "IPv6")
		for _, h := range []*fwHost{rateA, rateB} {
			if c, _, _ := mcpReq(h, f, full.value, "tools/list", nil, nil); c != "200" {
				t.Errorf("%s: control, %s before any failure: /mcp %s", n, h.name, c)
			}
			if c := bearer(h, f, "/rest/status", full.value); c != "200" {
				t.Errorf("%s: control, %s before any failure: /rest/status %s", n, h.name, c)
			}
		}
		var codesA, codesB []string
		var hdrA, hdrB map[string]string
		var bodyA string
		for i := 0; i < 4; i++ {
			tok := "fwt_AAAAAAAAAAAAAAAA_rate" + fmt.Sprint(i)
			c, hd, bd := mcpReq(rateA, f, tok, "tools/list", nil, nil)
			codesA, hdrA, bodyA = append(codesA, c), hd, bd
			cb, hb, _ := curlFull(rateB, webURL(rateB.gw(f), apiPort, "/rest/status"), "-H", "Authorization: Bearer "+tok)
			codesB, hdrB = append(codesB, cb), hb
		}
		t.Logf("%s: bad tokens at login-rate 3: /mcp from rateA %v (Retry-After %q); /rest/status from rateB %v (Retry-After %q)", n, codesA, hdrA["retry-after"], codesB, hdrB["retry-after"])
		for name, codes := range map[string][]string{"/mcp": codesA, "/rest/status": codesB} {
			if strings.Join(codes, " ") != "401 401 401 429" {
				t.Errorf("%s: %s: four bad tokens answered %v, want 401 401 401 429 (the core's lockout is at 5, so the web process's rate must be the one that trips)", n, name, codes)
			}
		}
		if hdrA["retry-after"] != "60" || hdrB["retry-after"] != "60" {
			t.Errorf("%s: Retry-After on the 429: /mcp %q, /rest/ %q, want 60", n, hdrA["retry-after"], hdrB["retry-after"])
		}
		if !strings.Contains(bodyA, "Too many bad tokens") {
			t.Errorf("%s: the 429 on /mcp is not the web process's own answer: %.120s", n, bodyA)
		}
		for _, h := range []*fwHost{rateA, rateB} {
			cm, hm, _ := mcpReq(h, f, full.value, "tools/list", nil, nil)
			cr, hr, _ := curlFull(h, webURL(h.gw(f), apiPort, "/rest/status"), "-H", "Authorization: Bearer "+full.value)
			t.Logf("%s: over the limit %s, good token: /mcp %s, /rest/status %s", n, h.name, cm, cr)
			if cm != "429" || cr != "429" || hm["retry-after"] == "" || hr["retry-after"] == "" {
				t.Errorf("%s: %s over the limit, good token: /mcp %s (Retry-After %q), /rest/status %s (Retry-After %q), want 429 with Retry-After on both", n, h.name, cm, hm["retry-after"], cr, hr["retry-after"])
			}
		}
		if c, _, _ := mcpReq(r.mgmt, f, full.value, "tools/list", nil, nil); c != "200" {
			t.Errorf("%s: control: a source that failed nothing, after the others hit the rate: /mcp %s", n, c)
		}
		if c := bearer(r.mgmt, f, "/rest/status", full.value); c != "200" {
			t.Errorf("%s: control: a source that failed nothing: /rest/status %s", n, c)
		}
	}
	x = b.Begin()
	x.Set("/system/service/api", "", obj{"login-rate": 10})
	x.Commit()

	// (h) turned off again by a commit: /mcp is gone, and a confirmation begun before is not honoured.
	f := ipv4
	cr := mcpSDK(t, r.mgmt, f, full.value, "none", "call", "fw_candidate_create", "{}")
	cand := fmt.Sprint(mcpSub(cr, "structured")["id"])
	pend := "198.51.100.99/32"
	if res := mcpSDK(t, r.mgmt, f, full.value, "none", "call", "fw_add", fmt.Sprintf(`{"candidate":%q,"path":"/ip/address","fields":{"address":%q,"interface":"mcp0"}}`, cand, pend)); mcpIsErr(res) {
		t.Fatalf("staging the pending row: %v", res)
	}
	commitCall := func(extra map[string]any) (string, string) {
		params := map[string]any{"name": "fw_commit", "arguments": map[string]any{"candidate": cand, "message": "in flight"}}
		for k, v := range extra {
			params[k] = v
		}
		c, _, body := mcpReq(r.mgmt, f, full.value, "tools/call", params, map[string]any{"elicitation": map[string]any{}})
		return c, body
	}
	c1, body1 := commitCall(nil)
	var leg1 struct {
		Result struct {
			ResultType   string `json:"resultType"`
			RequestState string `json:"requestState"`
		} `json:"result"`
	}
	json.Unmarshal([]byte(body1), &leg1)
	if c1 != "200" || leg1.Result.ResultType != "input_required" || leg1.Result.RequestState == "" {
		t.Fatalf("the first leg of a confirmation: %s %.300s", c1, body1)
	}
	answer := map[string]any{"requestState": leg1.Result.RequestState, "inputResponses": map[string]any{"confirm": map[string]any{"action": "accept", "content": map[string]any{"confirm": true}}}}
	if mcpKernelHas(b, ipv4, "mcp0", pend) || mcpRowHas(b, "/rest/ip/address", pend) {
		t.Fatal("the pending row was applied by the first leg alone")
	}
	setMCP(false)
	waitMCP(r.mgmt, "404")
	for _, ff := range fams {
		n := ff.pick("IPv4", "IPv6")
		for name, tok := range map[string]string{"full": full.value, "read-only": ro.value} {
			if c, _, _ := mcpReq(r.mgmt, ff, tok, "tools/list", nil, nil); c != "404" {
				t.Errorf("%s, mcp off again, %s token: /mcp %s, want 404", n, name, c)
			}
		}
		if c := bearer(r.mgmt, ff, "/rest/status", full.value); c != "200" {
			t.Errorf("%s, control: /rest/status with mcp off again: %s", n, c)
		}
	}
	if c, body := commitCall(answer); c != "404" || strings.Contains(body, "complete") {
		t.Errorf("the second leg of a confirmation after mcp was turned off: %s %.200s, want 404", c, body)
	}
	if mcpKernelHas(b, ipv4, "mcp0", pend) || mcpRowHas(b, "/rest/ip/address", pend) {
		t.Error("a confirmation begun before mcp was turned off was honoured: the row is in the box")
	}
	// What the sealed state does once mcp is back on is the protocol's own rule (single use, 5 minutes,
	// bound to the token, the tool, the arguments and the candidate as it was shown): recorded, not asserted.
	setMCP(true)
	waitMCP(r.mgmt, "200")
	c2, body2 := commitCall(answer)
	t.Logf("the same second leg replayed after mcp was turned on again: %s, applied: %v (%.700s)", c2, mcpRowHas(b, "/rest/ip/address", pend), strings.ReplaceAll(body2, "\n", " "))
}
