package web_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	fw "flintwall.org/flintwall/internal/recon/fw"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/web"
)

// The tour box's stand-in for what M8 step 4a's windows read of the firewall: the zone matrix and a pair's compiled
// chain as rows (the policy's matrix and compile actions, A-4304), and a rule's counters and pairs. Built from the
// box's own zones, policy rows and rules, running or a candidate, so a move staged in the UI shows in the chain the
// UI reads; the counters are fixed numbers the tour reads back. The real producers are in internal/recon/fw
// (actions.go, views.go), and their shape is what this gives.

// tourRuleCounts are each rule's packets and bytes, by name.
var tourRuleCounts = map[string][2]uint64{"web-out": {40, 52000}, "dns-v6": {12, 1500}, "web-v4": {7, 900}, "ssh-block": {3, 180}}

// tourDefaultHits are the packets each pair's default action caught.
var tourDefaultHits = map[string]uint64{"TRUST>INTERNET": 3, "INTERNET>DMZ": 1}

// tourUnzoned are the interfaces the matrix says are in no zone.
var tourUnzoned = []string{"ether9"}

func zoneNamesOf(c *schema.Config) map[string]string {
	out := map[string]string{}
	for _, z := range c.Rows(firewall.ZonePath) {
		out[z.ID] = z.Get("name").Str()
	}
	return out
}

func nameOf(names map[string]string, v string) string {
	if n, ok := names[v]; ok {
		return n
	}
	return v
}

func ruleIn(names map[string]string, r schema.Row, from, to string) bool {
	if r.Get("disabled").Bool() {
		return false
	}
	f, t := nameOf(names, r.Get("from").Str()), nameOf(names, r.Get("to").Str())
	fits := func(a, b string) bool { return a == b || (a == "any" && b != "self") }
	return fits(f, from) && fits(t, to)
}

func configFor(ctx context.Context, args map[string]any) (*schema.Config, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.Running == nil {
		return nil, fmt.Errorf("no action environment")
	}
	if id, _ := args["candidate"].(string); id != "" && env.Candidate != nil {
		e, err := env.Candidate(id)
		if err != nil {
			return nil, err
		}
		return e.Config, nil
	}
	return env.Running().Config, nil
}

func (s *fwStandIn) policyAction(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	c, err := configFor(ctx, args)
	if err != nil {
		return nil, err
	}
	names := zoneNamesOf(c)
	var zones []string
	for _, z := range c.Rows(firewall.ZonePath) {
		zones = append(zones, z.Get("name").Str())
	}
	switch name {
	case "matrix":
		var pairs []map[string]any
		for _, a := range zones {
			for _, b := range append(append([]string{}, zones...), "self") {
				pairs = append(pairs, tourPair(c, names, a, b))
			}
			pairs = append(pairs, tourPair(c, names, "self", a))
		}
		return map[string]any{"pairs": pairs, "unzoned-interfaces": tourUnzoned, "lint-findings": tourFindings(c)}, nil
	case "compile":
		from, to := fmt.Sprint(args["from"]), fmt.Sprint(args["to"])
		p := from + ">" + to
		// The shape read on a box: the established and the ICMP errors
		// rows twice, one per direction or family, each pair sharing one counter; the untracked and record rows; a
		// rule's line in the pair is its match line, which jumps to the rule's own chain and has no counter.
		pc := func(kind string) string { return "p_" + from + "." + to + "." + kind }
		line := func(tag, text, counter string, packets, bytes uint64) map[string]any {
			m := map[string]any{"tag": tag, "kind": "implicit", "text": text + ` comment "` + tag + `"`}
			if counter != "" {
				m["counter"], m["packets"], m["bytes"] = counter, packets, bytes
			}
			return m
		}
		rows := []map[string]any{
			line("implicit:pair", `counter name "`+pc("in")+`"`, pc("in"), 120, 9000),
			line("implicit:established", `ct direction original ct state established,related counter name "`+pc("established")+`" accept`, pc("established"), 100, 80000),
			line("implicit:established", `ct direction reply ct state established,related counter name "`+pc("established")+`" accept`, pc("established"), 100, 80000),
			line("implicit:invalid-drop", `ct state invalid counter name "`+pc("invalid")+`" drop`, pc("invalid"), 2, 120),
			line("implicit:record-zones", `ct state new ct mark set ct mark & 0xff000fff | 0x00081000`, "", 0, 0),
			line("implicit:untracked-log", `ct state untracked counter name "`+pc("untracked.log-seen")+`" limit rate 10/second log`, pc("untracked.log-seen"), 0, 0),
			line("implicit:untracked-drop", `ct state untracked counter name "`+pc("untracked")+`" drop`, pc("untracked"), 0, 0),
			line("implicit:icmp-errors", `ct state related icmp type { destination-unreachable, time-exceeded, parameter-problem } counter name "`+pc("icmp-errors")+`" accept`, pc("icmp-errors"), 4, 300),
			line("implicit:icmp-errors", `ct state related icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } counter name "`+pc("icmp-errors")+`" accept`, pc("icmp-errors"), 4, 300),
		}
		for _, r := range c.Rows(firewall.RulePath) {
			if !ruleIn(names, r, from, to) {
				continue
			}
			rows = append(rows, map[string]any{"tag": "rule:" + r.ID + ":match", "kind": "rule", "rule": r.ID, "part": "match", "text": tourRuleText(r) + ` comment "rule:` + r.ID + `:match"`})
		}
		rows = append(rows,
			line("implicit:default-record", `ct state new limit rate 10/second log`, "", 0, 0),
			line("implicit:default", `counter name "`+pc("default")+`" drop`, pc("default"), tourDefaultHits[p], tourDefaultHits[p]*60),
		)
		return map[string]any{"check": "ok", "chain": "pair_" + from + "." + to, "rows": rows}, nil
	}
	return nil, recon.ErrNoAction
}

// tourFindings are the configuration check's findings as the core words them, "code: text", and the ones the real
// core would give a pair (whole zone names, A-5102).
func tourFindings(c *schema.Config) []string {
	var out []string
	for _, f := range firewall.Check(c, nil, "", nil) {
		out = append(out, f.Code+": "+f.Message)
	}
	return out
}

func tourPair(c *schema.Config, names map[string]string, from, to string) map[string]any {
	verdict, explicit, tracking := "deny (no row)", false, "stateful"
	if from == "self" {
		verdict = "accept (default)"
	}
	for _, p := range c.Rows(firewall.PolicyPath) {
		if nameOf(names, p.Get("from").Str()) == from && nameOf(names, p.Get("to").Str()) == to {
			explicit, verdict = true, "drop"
			if v := p.Get("default-action").Str(); v != "" {
				verdict = v
			}
			if v := p.Get("tracking").Str(); v != "" {
				tracking = v
			}
		}
	}
	n := 0
	for _, r := range c.Rows(firewall.RulePath) {
		if ruleIn(names, r, from, to) {
			n++
		}
	}
	// The implicit rows' count, as the core says it (the compiled chain's implicit lines), for the pair's row (A-4551).
	out := map[string]any{"from": from, "to": to, "verdict": verdict, "explicit": explicit, "tracking": tracking, "rule-count": n, "default-hits": tourDefaultHits[from+">"+to], "implicit-row-count": 10}
	if n > 0 {
		out["packets"] = 120
	}
	var found []string
	for _, f := range tourFindings(c) {
		if fw.MentionsPair(f, firewall.Pair{From: from, To: to}) {
			found = append(found, f)
		}
	}
	out["findings"] = found
	return out
}

// tourRuleText is a rule's line as the compiler would write its match, enough to read: the family by its address.
func tourRuleText(r schema.Row) string {
	var b strings.Builder
	for _, a := range r.Get("dst-address").Items() {
		fam := "ip"
		if strings.Contains(a.Str(), ":") {
			fam = "ip6"
		}
		fmt.Fprintf(&b, "%s daddr %s ", fam, a.Str())
	}
	for _, p := range r.Get("protocol").Items() {
		fmt.Fprintf(&b, "meta l4proto %s ", p.Str())
	}
	for _, p := range r.Get("dst-port").Items() {
		fmt.Fprintf(&b, "th dport %s ", p.Str())
	}
	fmt.Fprintf(&b, "goto rl_%s", r.ID)
	return b.String()
}

// checkSpecialStandIn is TestTourFirewallStandIn's part for step 4a: through the real web process and core, the
// matrix has every pair with its verdict and the three TRUST>INTERNET rules, a pair's chain lists those rules in the
// list's order between its implicit rows and its default, and a rule's status has its counters. The control is a
// pair with no row, which denies and holds no rule.
func checkSpecialStandIn(t *testing.T, fam, base, cookie, csrf string) {
	t.Helper()
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	raw := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, base+path, rd)
		req.Header.Set("Cookie", web.CookieName+"="+cookie)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(web.HeaderCSRF, csrf)
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	// A-4317: an action given the id of a candidate that is gone answers as a read of it does, 404 E-CANDIDATE, not a
	// 500; the same action with no candidate is the control.
	for a, args := range map[string]map[string]any{"matrix": {}, "compile": {"from": "TRUST", "to": "INTERNET"}} {
		gone := map[string]any{"candidate": "01M8GONEGONEGONEGONEGONE00"}
		for k, v := range args {
			gone[k] = v
		}
		code, out := raw("POST", "/rest/firewall/policy/action/"+a, gone)
		if code != 404 || !strings.Contains(fmt.Sprint(out), "E-CANDIDATE") {
			t.Errorf("%s: %s with a gone candidate: %d %v", fam, a, code, out)
		}
		if code, out := raw("POST", "/rest/firewall/policy/action/"+a, args); code != 200 {
			t.Errorf("%s: %s with no candidate (the control): %d %v", fam, a, code, out)
		}
	}
	do := func(method, path string, body any) map[string]any {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, base+path, rd)
		req.Header.Set("Cookie", web.CookieName+"="+cookie)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(web.HeaderCSRF, csrf)
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode != 200 {
			t.Fatalf("%s %s %s: %d %v", fam, method, path, resp.StatusCode, out)
		}
		return out
	}
	m := do("POST", "/rest/firewall/policy/action/matrix", map[string]any{})
	byPair := map[string]map[string]any{}
	for _, p := range m["pairs"].([]any) {
		x := p.(map[string]any)
		byPair[fmt.Sprint(x["from"], ">", x["to"])] = x
	}
	if p := byPair["TRUST>INTERNET"]; p == nil || p["rule-count"] != float64(3) || p["verdict"] != "drop" || p["explicit"] != true {
		t.Errorf("%s: TRUST>INTERNET is %v", fam, p)
	}
	if p := byPair["INTERNET>TRUST"]; p == nil || p["rule-count"] != float64(0) || p["verdict"] != "deny (no row)" {
		t.Errorf("%s: INTERNET>TRUST (the control) is %v", fam, p)
	}
	if p := byPair["self>TRUST"]; p == nil || p["verdict"] != "accept (default)" {
		t.Errorf("%s: self>TRUST is %v", fam, p)
	}
	ch := do("POST", "/rest/firewall/policy/action/compile", map[string]any{"from": "TRUST", "to": "INTERNET"})
	var kinds, texts []string
	for _, r := range ch["rows"].([]any) {
		x := r.(map[string]any)
		kinds = append(kinds, fmt.Sprint(x["kind"]))
		texts = append(texts, fmt.Sprint(x["text"]))
	}
	all := strings.Join(texts, "\n")
	i6, i4, ib := strings.Index(all, "ip6 daddr 2001:db8::/32"), strings.Index(all, "ip daddr 192.0.2.0/24"), strings.Index(all, "th dport 22")
	if kinds[0] != "implicit" || kinds[len(kinds)-1] != "implicit" || !(i6 >= 0 && i6 < i4 && i4 < ib) {
		t.Errorf("%s: the TRUST>INTERNET chain is %v\n%s", fam, kinds, all)
	}
	st := do("GET", "/rest/firewall/rule?view=status&fields=packets,pairs", nil)
	found := false
	for _, r := range st["rows"].([]any) {
		x := r.(map[string]any)
		s, _ := x["status"].(map[string]any)
		if s != nil && s["packets"] == float64(7) && fmt.Sprint(s["pairs"]) == "[TRUST>INTERNET]" {
			found = true
		}
	}
	if !found {
		t.Errorf("%s: no rule's status has web-v4's counters and pair: %v", fam, st["rows"])
	}
}

func ruleStatus(row schema.EffRow) map[string]any {
	if shotRuleStatus != nil {
		return shotRuleStatus(row)
	}
	c := row.Effective().Config
	names := zoneNamesOf(c)
	v := tourRuleCounts[row.Get("name").Str()]
	// dns-v6 is in a stateless pair, as the core's own status says of a rule there, so its Logging section opens (A-4768).
	out := map[string]any{"stateless": row.Get("name").Str() == "dns-v6", "packets": v[0], "bytes": v[1], "pairs": []string{nameOf(names, row.Get("from").Str()) + ">" + nameOf(names, row.Get("to").Str())}}
	// The last hit, as the firewall writes it (A-4722): web-out seen to move two minutes ago, dns-v6 hit before the
	// watch began, web-v4 never hit since; every other rule as watched since the box's start with no hit.
	since := tourStart.UTC().Format(time.RFC3339)
	out["last-hit-since"] = since
	switch row.Get("name").Str() {
	case "web-out":
		out["last-hit"], out["last-hit-within"] = time.Now().Add(-2*time.Minute).UTC().Format(time.RFC3339), 5
	case "dns-v6":
		out["last-hit-before"] = true
	}
	return out
}

// tourStart is when the tour box's stand-in began watching its counters.
var tourStart = time.Now()
