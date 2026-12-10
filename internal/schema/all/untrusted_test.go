package all

import (
	"regexp"
	"testing"
)

// Status text that an outside party chose is marked FromNetwork, so a client strips what could mislead
// before it shows it. A field whose name says it holds what a remote end last said
// (an error, a reason, a reply, a status the addon gave) is held to the mark, unless it is listed here as
// text the box made itself, with the reason.
var outsideText = regexp.MustCompile(`^last-error|^acme-last-error$|^last-result-code$|^last-disconnect-reason$|^last-notification-received$|^last-reply$|^reported-status$|^last-failure-reason$`)

var outsideTextIsOurs = map[string]string{
	"/system/logging/action last-error":           "the log daemon's own failure to write, worded by the box",
	"/routing/check last-error":                   "the probe worker's own words: timeout, refused, no-route",
	"/ip/dhcp-server/settings last-error":         "what went wrong starting Kea, as the box words it",
	"/ipv6/dhcp-server/settings last-error":       "what went wrong starting Kea, as the box words it",
	"/routing/bgp/session last-error-class":       "one word of a closed list the box chose from the prefix",
	"/interface/pppoe-client last-failure-reason": "the box's own reading of pppd's exit",
	"/interface/l2tp-client last-failure-reason":  "the box's own reading of pppd's exit",
}

// T-STATUS-6.
func TestTextAnOutsidePartyChoseIsMarked(t *testing.T) {
	fields, keys := statusFieldKeys(t)
	checked := 0
	for _, k := range keys {
		f := fields[k]
		if !outsideText.MatchString(f.Name) {
			continue
		}
		if _, ours := outsideTextIsOurs[k]; ours {
			continue
		}
		checked++
		if !f.Type.Meta().Untrusted {
			t.Errorf("%s holds text from outside the box and is not marked FromNetwork", k)
		}
	}
	if checked < 15 {
		t.Errorf("only %d fields matched: the walk has stopped reading them", checked)
	}
	for k, why := range outsideTextIsOurs {
		f, ok := fields[k]
		if !ok {
			t.Errorf("%s is excused and no longer exists", k)
		} else if f.Type.Meta().Untrusted {
			t.Errorf("%s is excused as the box's own text but is marked from outside", k)
		}
		if why == "" {
			t.Errorf("%s is excused with no reason", k)
		}
	}
}
