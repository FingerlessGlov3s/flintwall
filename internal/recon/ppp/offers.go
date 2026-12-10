package ppp

// maxOffers is the most concentrators one scan lists: far more than any segment has. Whoever sees
// the broadcast request can answer it with its Host-Uniq as often as the link carries frames, so
// what is kept has to be bounded.
const maxOffers = 64

// offerSet keeps one offer for each source MAC, up to maxOffers.
type offerSet struct {
	list []map[string]any
	seen map[string]int
	// More says an offer from a further source was left out for want of room.
	More bool
}

// add takes one offer. A later offer from a MAC already listed replaces its earlier one, so a
// source sending many is one row; a new MAC past the limit sets More and is dropped.
func (s *offerSet) add(o map[string]any) {
	mac, _ := o["mac-address"].(string)
	if s.seen == nil {
		s.seen = map[string]int{}
	}
	if i, ok := s.seen[mac]; ok {
		s.list[i] = o
		return
	}
	if len(s.list) >= maxOffers {
		s.More = true
		return
	}
	s.seen[mac] = len(s.list)
	s.list = append(s.list, o)
}

func (s *offerSet) offers() []map[string]any {
	if s.list == nil {
		return []map[string]any{}
	}
	return s.list
}
