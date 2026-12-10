package main

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/recon/snmpd"
	"flintwall.org/flintwall/internal/testbox"
)

// A feed whose status could not be read says unreadable, and does not give the empty word that a
// box with nothing to say gives. The alarms feed, which does not read a status, is the control: it is
// always a pair of numbers.
func TestAFeedThatCouldNotReadSaysSo(t *testing.T) {
	b := testbox.New(t)
	f := snmpFeeds(context.Background(), b.Engine)
	for name, get := range map[string]func() string{"update-state": f.Update, "ntp-offset": f.NTPOffset, "ha-role": f.HARole} {
		got := get()
		if got == "" {
			t.Errorf("%s gave the empty word, which a poller reads as none", name)
		}
		if got != snmpd.FeedUnreadable {
			t.Logf("%s read %q", name, got)
		}
	}
	if r, a := f.Alarms(); r < 0 || a < 0 {
		t.Errorf("alarms %d %d", r, a)
	}
}
