package netdev

import (
	"maps"
	"sort"
)

// handover is one record moving from a row that is gone to a wanted row that stands for the same object:
// From and To are the row ids, and At the wanted row's place in the list the pairing was given.
type handover struct {
	From, To string
	At       int
}

// handoverPairs finds the records whose row is gone while a wanted row, with no record of its own, stands for
// the same object: one commit that removes a row and adds another for the same thing, as a restore of another
// box's export does (its rows carry that box's ids) or a person who deletes a row and adds one of the same
// name. Without a handover the old record's removal runs after the new row is applied and takes away what
// the new row stands for, and the commit is reverted at verify (A-5735 for ports, A-5713 for everything else
// a reconciler keeps by row id).
//
// recs are the records by row id, wanted the wanted rows' ids in plan order, and same says whether the record
// of a gone row, gone, is for the object the wanted row at index i stands for. Each record goes to at most
// one row and each row takes at most one record; the first match in id order wins, so the result does not
// depend on map order. A row for a different thing takes nothing: that is same's to say.
func handoverPairs[R any](recs map[string]R, wanted []string, same func(gone string, rec R, i int) bool) []handover {
	want := make(map[string]bool, len(wanted))
	for _, id := range wanted {
		want[id] = true
	}
	var gone []string
	for id := range recs {
		if !want[id] {
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	sort.Strings(gone)
	taken := map[string]bool{}
	var out []handover
	for _, id := range gone {
		for i, w := range wanted {
			if _, has := recs[w]; has || taken[w] {
				continue
			}
			if !same(id, recs[id], i) {
				continue
			}
			taken[w] = true
			out = append(out, handover{From: id, To: w, At: i})
			break
		}
	}
	return out
}

// handedOver is recs as the plan should see them once the handovers are applied: each record under its new
// row's id. recs itself is not changed; with no handovers it is returned as it is.
func handedOver[R any](recs map[string]R, hs []handover) map[string]R {
	if len(hs) == 0 {
		return recs
	}
	out := maps.Clone(recs)
	for _, h := range hs {
		out[h.To] = recs[h.From]
		delete(out, h.From)
	}
	return out
}
