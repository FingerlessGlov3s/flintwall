package repotest

import (
	"fmt"
	"regexp"
	"sort"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// A read action's answer is shown by a window as text lines or as a table, which the action declares with Shows. An
// action whose answer is an object of named fields, such as one record or a status block, says so by being listed here
// with the reason, so a read action added without either fails this test instead of reaching a window undeclared.

// answersObject is each read action (key "path name") that answers with named fields.
var answersObject = map[string]string{
	"/routing/bird configure-check":           "one verdict, a result line",
	"/routing/filter test":                    "per peer and family: what would be accepted, rejected and changed, with examples",
	"/system/user/group check":                "one verdict of named fields",
	"/system/certificate export":              "the certificate, and the encrypted key when asked: two named fields",
	"/system/trigger test":                    "the conditions, what would happen and the holds: named fields",
	"/system/logging/audit verify":            "one verdict of named fields",
	"/interface monitor-traffic":              "one block of live counters",
	"/interface/ethernet monitor":             "a status block",
	"/interface/bridge monitor":               "a status block",
	"/interface/bridge/port monitor":          "a status block",
	"/interface/bond monitor":                 "a status block",
	"/interface/bond monitor-slaves":          "a status block",
	"/interface/gre monitor":                  "a status block",
	"/interface/ipip monitor":                 "a status block",
	"/interface/sit monitor":                  "a status block",
	"/interface/vxlan monitor":                "a status block",
	"/interface/wireguard monitor":            "a status block",
	"/interface/pppoe-client monitor":         "a status block",
	"/interface/l2tp-client monitor":          "a status block",
	"/ip/settings/interface show-effective":   "one entry per setting, keyed by the setting's name",
	"/ipv6/settings/interface show-effective": "one entry per setting, keyed by the setting's name",
	"/ip/route lookup":                        "one answer of named fields",
	"/ip/route explain":                       "the reason, the chain and the candidates: named fields",
	"/ipv6/route lookup":                      "one answer of named fields",
	"/ipv6/route explain":                     "the reason, the chain and the candidates: named fields",
	"/routing/rule lookup":                    "one answer of named fields",
	"/ip/dns/access check":                    "one verdict of named fields",
	"/firewall/zone compile":                  "the check result and the zone's pieces: named fields",
	"/firewall/policy matrix":                 "the pairs, the unzoned interfaces, the findings and the notes: named fields",
	"/firewall/policy compile":                "the check result and the pair's chain: named fields",
	"/firewall/rule compile":                  "the check result and the rule's lines: named fields",
	"/firewall/nat compile":                   "the check result and the rule's lines: named fields",
	"/firewall/mangle compile":                "the check result and the rule's lines: named fields",
	"/firewall/alias-list lookup":             "the address, the aliases and the rules that hold it: named fields",
	"/firewall/alias-list expand":             "a nested record of an alias and its members",
	"/firewall/alias-list compile":            "the check result and the alias's sets: named fields",
	"/firewall/ip-database info":              "the addresses and the attribution notice: two named fields",
	"/firewall/service-list compile":          "the check result and the service's set: named fields",
	"/firewall/ct-timeout-policy compile":     "the check result and the policy's object: named fields",
	"/firewall/helper compile":                "the check result, the helper's objects and rules: named fields",
	"/firewall/connection summary":            "totals and counts by protocol, state and pair: named fields",
	"/firewall/connection-log stats":          "counters of named fields",
	"/firewall/settings compile":              "the check result and the whole ruleset text: named fields",
	"/firewall/simulate evaluate":             "one verdict with the path the packet took: named fields",
}

// readAnswers are the actions whose answer a window has to show: read-only, and neither a file nor a candidate.
func readAnswers(objs []*schema.Object) map[string]schema.Action {
	out := map[string]schema.Action{}
	for _, o := range objs {
		for _, a := range o.Actions {
			if a.ReadOnly && a.Result == "" {
				out[o.Path+" "+a.Name] = a
			}
		}
	}
	return out
}

// showsProblems says what is wrong with the declarations of objs against the answersObject list given.
func showsProblems(objs []*schema.Object, objects map[string]string, skip func(string) bool) []string {
	var out []string
	have := readAnswers(objs)
	for key, a := range have {
		if skip(key) {
			continue
		}
		_, listed := objects[key]
		switch {
		case a.Shows == "" && !listed:
			out = append(out, key+": a read action with no Shows, and not listed as answering an object")
		case a.Shows != "" && listed:
			out = append(out, key+": declares Shows ("+a.Shows+") and is also listed as answering an object")
		}
	}
	for key := range objects {
		if skip(key) {
			continue
		}
		if _, ok := have[key]; !ok {
			out = append(out, key+": listed as answering an object, but is not a read action with an answer")
		}
	}
	sort.Strings(out)
	return out
}

func TestReadActionsDeclareHowTheyAreShown(t *testing.T) {
	listed := map[string]string{}
	for k, v := range answersObject {
		listed[k] = v
	}
	for _, p := range showsProblems(all.Objects(), listed, func(string) bool { return false }) {
		t.Error(p)
	}
}

// TestShowsCheckCanFail runs the check on a made-up list: a read action with neither is reported, and so is each
// wrong entry of the list, while a file, a write and a declared action are not.
func TestShowsCheckCanFail(t *testing.T) {
	none := func(string) bool { return false }
	objs := []*schema.Object{{Path: "/x", Actions: []schema.Action{
		{Name: "bare", ReadOnly: true},
		{Name: "lines", ReadOnly: true, Shows: schema.ShowsLines},
		{Name: "file", ReadOnly: true, Result: schema.ResultFile},
		{Name: "write"},
		{Name: "record", ReadOnly: true},
		{Name: "both", ReadOnly: true, Shows: schema.ShowsTable},
	}}}
	got := fmt.Sprint(showsProblems(objs, map[string]string{
		"/x record": "one record",
		"/x both":   "wrongly listed",
		"/x write":  "not a read action",
		"/x gone":   "does not exist",
	}, none))
	for _, want := range []string{"/x bare: a read action with no Shows", "/x both: declares Shows", "/x write: listed", "/x gone: listed"} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(got) {
			t.Errorf("not reported: %q in %s", want, got)
		}
	}
	for _, not := range []string{"/x lines", "/x file", "/x record:"} {
		if regexp.MustCompile(regexp.QuoteMeta(not)).MatchString(got) {
			t.Errorf("reported though fine: %q in %s", not, got)
		}
	}
	// And a clean list reports nothing: the positive control.
	clean := []*schema.Object{{Path: "/x", Actions: []schema.Action{{Name: "bare", ReadOnly: true}}}}
	if p := showsProblems(clean, map[string]string{"/x bare": "one record"}, none); len(p) != 0 {
		t.Errorf("a listed object answer was reported: %v", p)
	}
}
