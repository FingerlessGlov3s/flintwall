package commit

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A report held for an actor path rules limit keeps the text of a problem on a
// command's path, withholds one on an object path it can't read, and shows the plan, drift and a
// failure only in the held form, whether or not a row was withheld.
func TestHoldReportKeepsCommandProblemsAndAlwaysHoldsThePlan(t *testing.T) {
	limited := Actor{User: "olga", Perms: AllPerms(), Allow: func(path, verb string) bool { return path == "/test/link" }}
	isObject := func(p string) bool { return p == "/test/link" || p == "/system/user" }
	mk := func() *Report {
		return &Report{
			Rows: []schema.RowDiff{{Path: "/test/link", ID: "a"}},
			Problems: []schema.Problem{
				{Severity: schema.SevError, Code: "E-CONFIRM-1", Path: "/commit", Message: "needs confirm="},
				{Severity: schema.SevError, Code: "E-SESSION", Path: "/rollback", Message: "no such session"},
				{Severity: schema.SevWarning, Code: "W-USER-2", Path: "/system/user", Message: "secret detail"},
			},
			Plan:   []recon.Op{{Subsystem: "link", Kind: "update", Object: "eth9", Detail: "from another row"}},
			Drift:  []recon.Drift{{Subsystem: "link", Object: "eth7"}},
			Failed: &StepFailure{Step: "apply", Error: "eth7 refused"},
		}
	}
	rep := mk()
	limited.holdReport(rep, isObject)
	if rep.Problems[0].Message != "needs confirm=" || rep.Problems[1].Message != "no such session" {
		t.Errorf("a command's problem lost its text: %+v", rep.Problems)
	}
	if rep.Problems[2].Message == "secret detail" || rep.Problems[2].Code != "W-USER-2" {
		t.Errorf("the problem on an unreadable object: %+v", rep.Problems[2])
	}
	if rep.Withheld != 0 {
		t.Errorf("withheld %d with every row readable", rep.Withheld)
	}
	if rep.Plan[0].Object != "" || rep.Plan[0].Detail != "" || len(rep.Drift) != 0 || rep.Failed.Error == "eth7 refused" {
		t.Errorf("nothing was withheld and the plan, drift and failure came out whole: %+v %+v %+v", rep.Plan, rep.Drift, rep.Failed)
	}
	if strings.Contains(rep.Failed.Error, "can't read") || !strings.Contains(rep.Failed.Error, "whole box") {
		t.Errorf("nothing was withheld, yet the failure says a path was unreadable: %q", rep.Failed.Error)
	}
	// Control: with a row withheld the failure says it may concern a path the user can't read.
	rep = mk()
	rep.Rows = append(rep.Rows, schema.RowDiff{Path: "/test/other", ID: "b"})
	limited.holdReport(rep, isObject)
	if rep.Withheld != 1 || !strings.Contains(rep.Failed.Error, "can't read") {
		t.Errorf("a row withheld: %d %q", rep.Withheld, rep.Failed.Error)
	}
	rep = mk()
	limited.holdReport(rep, isObject)
	if rep.Plan[0].Kind != "update" || rep.Plan[0].Subsystem != "link" || rep.Failed.Step != "apply" {
		t.Errorf("the held form lost the step's kind or the failure's step: %+v %+v", rep.Plan, rep.Failed)
	}
	// Control: an actor no path rule limits sees all of it.
	rep = mk()
	Actor{User: "root"}.holdReport(rep, isObject)
	if rep.Plan[0].Object != "eth9" || len(rep.Drift) != 1 || rep.Failed.Error != "eth7 refused" || rep.Problems[2].Message != "secret detail" {
		t.Errorf("an unlimited actor's report was held: %+v", rep)
	}
}
