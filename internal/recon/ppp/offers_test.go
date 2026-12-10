package ppp

import (
	"fmt"
	"testing"
)

func TestOfferSetBoundsAndKeepsOnePerMAC(t *testing.T) {
	var s offerSet
	// One source sending thousands is one row (positive control: its last offer is the one kept).
	for i := 0; i < 5000; i++ {
		s.add(map[string]any{"mac-address": "02:00:00:00:00:01", "ac-name": fmt.Sprint("ac", i)})
	}
	if len(s.offers()) != 1 || s.offers()[0]["ac-name"] != "ac4999" || s.More {
		t.Fatalf("one source: %d rows, more %v, %v", len(s.offers()), s.More, s.offers())
	}
	// Many sources stop at the limit and say so.
	for i := 0; i < 1000; i++ {
		s.add(map[string]any{"mac-address": fmt.Sprintf("02:00:00:00:%02x:%02x", i>>8, i&0xff)})
	}
	if len(s.offers()) != maxOffers || !s.More {
		t.Fatalf("%d rows, more %v", len(s.offers()), s.More)
	}
	// An exactly full set with no further source says nothing more.
	var f offerSet
	for i := 0; i < maxOffers; i++ {
		f.add(map[string]any{"mac-address": fmt.Sprint("m", i)})
	}
	if len(f.offers()) != maxOffers || f.More {
		t.Errorf("exactly full: %d, more %v", len(f.offers()), f.More)
	}
	if got := (&offerSet{}).offers(); got == nil || len(got) != 0 {
		t.Errorf("empty set must be an empty list, got %v", got)
	}
}
