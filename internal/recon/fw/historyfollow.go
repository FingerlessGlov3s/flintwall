package fw

import (
	"context"
	"encoding/json"
	"sync"
)

// The connection log followed as its records are made (A-4805): the History's live tail. The helper's lines reach
// the core in batches (helperLines, helperHeld); each follower is handed a copy of each batch's lines on a channel
// of its own, never waited for: a follower that falls behind loses lines, counted and said, and the core's loop is
// never held.

// followQueue is the most batches one follower holds before the next is counted as lost.
const followQueue = 64

type recFollowers struct {
	mu   sync.Mutex
	next int
	subs map[int]chan [][]byte
	lost map[int]uint64
}

// notifyFollowers hands a batch's lines to every follower. Called by the helper's reader with no lock held.
func (c *ConnLog) notifyFollowers(lines [][]byte) {
	f := &c.follow
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.subs) == 0 || len(lines) == 0 {
		return
	}
	for id, ch := range f.subs {
		cp := make([][]byte, len(lines))
		for i, l := range lines {
			cp[i] = append([]byte(nil), l...)
		}
		select {
		case ch <- cp:
		default:
			f.lost[id] += uint64(len(lines))
		}
	}
}

// FollowRecords implements recon.RecordFollower: each record the connection log makes from now on, until ctx ends.
func (s *Firewall) FollowRecords(ctx context.Context, each func(map[string]any), lost func(uint64)) error {
	return s.Conns.Follow(ctx, each, lost)
}

// Follow hands each new record to each, as /firewall/connection-log writes it.
func (c *ConnLog) Follow(ctx context.Context, each func(map[string]any), lost func(uint64)) error {
	f := &c.follow
	f.mu.Lock()
	if f.subs == nil {
		f.subs, f.lost = map[int]chan [][]byte{}, map[int]uint64{}
	}
	id := f.next
	f.next++
	ch := make(chan [][]byte, followQueue)
	f.subs[id] = ch
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.subs, id)
		delete(f.lost, id)
		f.mu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case batch := <-ch:
			f.mu.Lock()
			n := f.lost[id]
			f.lost[id] = 0
			f.mu.Unlock()
			if n > 0 && lost != nil {
				lost(n)
			}
			recs := make([]Record, 0, len(batch))
			for _, l := range batch {
				var r Record
				if json.Unmarshal(l, &r) == nil && r.Sequence > 0 {
					recs = append(recs, r)
				}
			}
			for _, m := range recordMaps(recs) {
				each(m)
			}
		}
	}
}
