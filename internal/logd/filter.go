package logd

import (
	"slices"
	"strings"
	"time"
)

// Filter is what a read asks for. Every part that's set has to match.
type Filter struct {
	// Actions to read from. Empty is every memory and disk action, with an entry in two of them
	// given once.
	Actions []string `json:"actions,omitempty"`
	// After is an entry's id: only later ones. It's how a follow carries on.
	After uint64    `json:"after,omitempty"`
	Since time.Time `json:"since,omitzero"`
	Until time.Time `json:"until,omitzero"`
	// Topics, any of which matches.
	Topics []string `json:"topics,omitempty"`
	// Severity is a minimum, as in a rule: info is info and everything worse. Nil is any.
	Severity *Severity `json:"severity,omitempty"`
	Object   string    `json:"object,omitempty"`
	Event    string    `json:"event,omitempty"`
	Program  string    `json:"program,omitempty"`
	// Text is a case-insensitive substring of the line.
	Text string `json:"text,omitempty"`
	// Limit keeps the newest this many. 0 is 1000.
	Limit int `json:"limit,omitempty"`
}

func (f *Filter) limit() int {
	if f.Limit <= 0 {
		return 1000
	}
	return min(f.Limit, 100000)
}

// Match says whether an entry is wanted.
func (f *Filter) Match(e *Entry) bool {
	if e.ID <= f.After && f.After != 0 {
		return false
	}
	if !f.Since.IsZero() && e.Time.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && e.Time.After(f.Until) {
		return false
	}
	if len(f.Topics) > 0 && !slices.Contains(f.Topics, e.Topic) {
		return false
	}
	if f.Severity != nil && e.Severity > *f.Severity {
		return false
	}
	if f.Object != "" && e.Object != f.Object {
		return false
	}
	if f.Event != "" && e.Event != f.Event {
		return false
	}
	if f.Program != "" && e.Program != f.Program {
		return false
	}
	if f.Text != "" && !strings.Contains(strings.ToLower(e.Text()), strings.ToLower(f.Text)) {
		return false
	}
	return true
}

// keepNewest trims to the limit, keeping the end.
func keepNewest(es []Entry, n int) []Entry {
	if len(es) > n {
		return es[len(es)-n:]
	}
	return es
}

// matches says whether a rule takes an entry: its severity is at least the rule's, and its topic is
// one the rule lists, or the rule lists none, and isn't one it excludes.
func (r *Rule) matches(e *Entry) bool {
	if r.Disabled || e.Severity > r.Severity {
		return false
	}
	return r.Takes(e.Topic)
}

// Takes says whether a rule's topics take a topic, whatever its severity.
func (r Rule) Takes(topic string) bool {
	positive, hit := false, false
	for _, t := range r.Topics {
		if neg, ok := strings.CutPrefix(t, "!"); ok {
			if neg == topic {
				return false
			}
			continue
		}
		positive = true
		if t == topic {
			hit = true
		}
	}
	return !positive || hit
}
