package cli

import (
	"strings"
	"testing"
)

// A state is coloured by its tone in print detail, on a terminal, and nowhere else (A-3730): not
// in a table, not in the terse form, and not when the output is piped, whatever the colour
// preference says. The controls: the same row with colour on, on a terminal, is coloured; an
// ordinary status field (not a state) never is.
func TestStateTonesOnlyInDetailOnATerminal(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	state := TypeMeta{Kind: "state", States: []struct {
		Value string `json:"value"`
		Tone  string `json:"tone"`
	}{{"up", "ok"}, {"down", "error"}}}
	o := &Object{Path: "/x", Title: "X", Kind: "collection", Key: "name",
		Status: []StatusField{{Name: "link", Type: state}, {Name: "note", Type: TypeMeta{Kind: "string"}}}}
	rows := []effRow{{ID: "1", Flat: map[string]any{"link": "down", "note": "down"}}}
	p := printOpts{detail: true, status: true}

	s.prefs.color = "yes"
	got := s.renderDetail(o, rows, p)
	if !strings.Contains(got, "link=\x1b[31mdown\x1b[0m") {
		t.Errorf("control: an error state on a terminal with colour on is not red: %q", got)
	}
	if strings.Contains(got, "note=\x1b") {
		t.Errorf("a status field that is not a state was coloured: %q", got)
	}
	s.prefs.color = "no"
	if got := s.renderDetail(o, rows, p); strings.Contains(got, "\x1b") {
		t.Errorf("colour off still coloured: %q", got)
	}
	s.prefs.color = "yes"
	if got := s.renderTerse(o, rows, p); strings.Contains(got, "\x1b") {
		t.Errorf("the terse form was coloured: %q", got)
	}
	if got := s.renderTable(o, rows, printOpts{status: true}); strings.Contains(got, "\x1b") {
		t.Errorf("a table was coloured: %q", got)
	}
	term := s.o.Term
	s.o.Term = nil // output that is piped
	defer func() { s.o.Term = term }()
	if got := s.renderDetail(o, rows, p); strings.Contains(got, "\x1b") {
		t.Errorf("print detail on a pipe was coloured: %q", got)
	}
}
