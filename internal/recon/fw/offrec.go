package fw

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
)

// offloadEnd says which offloaded flows a purge ends (A-2104).
type offloadEnd struct {
	// Every ends every offloaded flow, as flush-flowtable does.
	Every bool
	// All are pairs, by their zone numbers in the connection mark, whose every offloaded flow ends:
	// their chain changed, so a flow let through by the old one may not pass the new.
	All []uint32
	// Zones are pairs naming a zone whose interfaces changed. Of their flows only those a record ties
	// to an interface in Moved end, and those with no record, as nothing then says which interfaces
	// they use. Records nil (they couldn't be read) ends them all.
	Zones   []uint32
	Moved   map[string]bool
	Records map[uint32][]offloadRecord
	// Tally, when set, counts the flows ended by reason, and those kept as "kept", for the log.
	Tally map[string]int
}

// offloadRecord is what the packet path wrote of an offloaded flow as it was offloaded: its original
// source, which tells two flows sharing a 32-bit id apart, and the interfaces its packet came in and
// went out on.
type offloadRecord struct {
	Src     netip.Addr
	In, Out string
}

// ends says whether an offloaded flow with this zone mark, conntrack id and original source ends.
func (e offloadEnd) ends(mark, id uint32, src netip.Addr) bool { return e.reason(mark, id, src) != "" }

// reason says why a flow ends, for the log: "pair" (its pair changed, or every flow ends), "moved"
// (its record names an interface that moved or is gone), "no-record" or "records-unread"; "" when
// it stays.
func (e offloadEnd) reason(mark, id uint32, src netip.Addr) string {
	switch {
	case e.Every || slices.Contains(e.All, mark):
		return "pair"
	case !slices.Contains(e.Zones, mark):
		return ""
	case e.Records == nil:
		return "records-unread"
	}
	src = src.Unmap()
	found := false
	for _, r := range e.Records[id] {
		if r.Src != src {
			continue // another flow's, sharing the id
		}
		found = true
		// An interface nft gives by number has no name now: it went, so it moved.
		for _, n := range []string{r.In, r.Out} {
			if _, err := strconv.Atoi(n); err == nil || n == "" || e.Moved[n] {
				return "moved"
			}
		}
	}
	if !found {
		return "no-record"
	}
	return ""
}

// movedInterfaces are the interfaces whose zone, by number, differs between two compiles: moved to
// another zone, into one from none, or out of every zone. ok is false when the earlier compile isn't
// known, so nothing can be said.
func movedInterfaces(prev, next *nft.Output) (moved map[string]bool, ok bool) {
	if prev == nil || next == nil || prev.ZoneIfs == nil {
		return nil, false
	}
	zoneOf := func(o *nft.Output) map[string]uint32 {
		m := map[string]uint32{}
		for z, ifs := range o.ZoneIfs {
			for _, i := range ifs {
				m[i] = o.ZoneNums[z]
			}
		}
		return m
	}
	a, b := zoneOf(prev), zoneOf(next)
	moved = map[string]bool{}
	for i, z := range a {
		if b[i] != z {
			moved[i] = true
		}
	}
	for i, z := range b {
		if a[i] != z {
			moved[i] = true
		}
	}
	return moved, true
}

// readOffloadRecords reads both families' records, by conntrack id. A variable, for tests.
var readOffloadRecords = func(s *Firewall) (map[uint32][]offloadRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out := map[uint32][]offloadRecord{}
	for _, set := range []string{nft.OffloadRecords4, nft.OffloadRecords6} {
		text, err := s.run(ctx, "", "-j", "list", "set", nft.Family, nft.Table, set)
		if err != nil {
			return nil, err
		}
		if err := parseOffloadRecords(text, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// parseOffloadRecords reads `nft -j list set` of a record set: each element is a concatenation of the
// id, the source and the two interfaces, with or without its expression around it.
func parseOffloadRecords(text string, out map[uint32][]offloadRecord) error {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return err
	}
	for _, o := range doc.Nftables {
		if o.Set == nil {
			continue
		}
		for _, raw := range o.Set.Elem {
			var e struct {
				Elem *struct {
					Val json.RawMessage `json:"val"`
				} `json:"elem"`
				Concat []json.RawMessage `json:"concat"`
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			parts := e.Concat
			if e.Elem != nil {
				var v struct {
					Concat []json.RawMessage `json:"concat"`
				}
				if err := json.Unmarshal(e.Elem.Val, &v); err != nil {
					return err
				}
				parts = v.Concat
			}
			if len(parts) != 4 {
				return fmt.Errorf("a record of %d parts, not 4: %s", len(parts), raw)
			}
			var id uint32
			var src string
			if err := json.Unmarshal(parts[0], &id); err != nil {
				return fmt.Errorf("a record's id: %w", err)
			}
			if err := json.Unmarshal(parts[1], &src); err != nil {
				return fmt.Errorf("a record's source: %w", err)
			}
			a, err := netip.ParseAddr(src)
			if err != nil {
				return err
			}
			out[id] = append(out[id], offloadRecord{Src: a.Unmap(), In: ifaceOfRecord(parts[2]), Out: ifaceOfRecord(parts[3])})
		}
	}
	return nil
}

// ifaceOfRecord is the interface name in a record's part. nft gives an interface that has no name now
// as a number, which is read through as a float and so, from a million, prints with an exponent that is
// not a number to the reason above; so a name is a string, an integer is kept as its own digits, and
// anything else (what can't be read) is "0", an interface that is gone, and the flow ends.
func ifaceOfRecord(raw json.RawMessage) string {
	var n string
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	// The number's own text, not a float's print: a plain integer is an interface number as it stands.
	if txt := strings.TrimSpace(string(raw)); strings.Trim(txt, "0123456789") == "" && txt != "" {
		return txt
	}
	return "0"
}
