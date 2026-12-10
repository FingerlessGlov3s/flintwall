package web_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/logd"
)

// The firewall stand-in follows its log as logd does (A-4736), so the tour's log tails are pushed over the event
// socket: while anyone follows, it adds its line a second as a read of the log does, and hands each new line that
// the follow's filter matches to the follower. Its read of the log (fwtour_test.go) is unchanged, so a page that
// polls (the socket down, the switch the tour uses) sees the same lines.

func (s *fwStandIn) CanFollow() bool { return true }

// follows counts the follows started, which the tour reads back: one for every page with the same filter.
func (s *fwStandIn) Follows() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.followed
}

func (s *fwStandIn) FollowLog(ctx context.Context, f logd.Filter, each func(logd.Entry), _ func(uint64)) error {
	s.mu.Lock()
	s.followed++
	last := s.next
	// What logd sends of the past first: the lines since the follow's time.
	var past []map[string]any
	for _, r := range s.log {
		t, _ := time.Parse(time.RFC3339Nano, r["time"].(string))
		if !f.Since.IsZero() && !t.Before(f.Since) {
			past = append(past, r)
		}
	}
	s.mu.Unlock()
	send := func(rows []map[string]any) {
		for _, r := range rows {
			e := standInEntry(r)
			if len(f.Topics) > 0 && !slices.Contains(f.Topics, e.Topic) {
				continue
			}
			if f.Object != "" && e.Object != f.Object {
				continue
			}
			if f.Text != "" && !strings.Contains(strings.ToLower(e.Message+" "+r["fields"].(string)), strings.ToLower(f.Text)) {
				continue
			}
			each(e)
		}
	}
	send(past)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		s.mu.Lock()
		s.tick()
		var fresh []map[string]any
		for _, r := range s.log {
			if id, _ := strconv.ParseUint(r["id"].(string), 10, 64); id > last {
				fresh = append(fresh, r)
			}
		}
		last = s.next
		s.mu.Unlock()
		send(fresh)
	}
}

// standInEntry is a row of the stand-in's log as logd's entry, which the core makes the same row of again.
func standInEntry(r map[string]any) logd.Entry {
	id, _ := strconv.ParseUint(r["id"].(string), 10, 64)
	t, _ := time.Parse(time.RFC3339Nano, r["time"].(string))
	sev, _ := logd.ParseSeverity(r["severity"].(string))
	e := logd.Entry{ID: id, Time: t, Topic: r["topic"].(string), Severity: sev, Message: r["message"].(string), Program: str(r["program"]), Source: str(r["source"]), Object: str(r["object"]), Event: str(r["event"])}
	for _, kv := range strings.Fields(str(r["fields"])) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			e.Fields = append(e.Fields, logd.Field{K: k, V: v})
		}
	}
	return e
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// FollowRecords is the stand-in's connection log followed (recon.RecordFollower), for the History's live tail: its
// records are fixed, so nothing new comes; the tail's new rows are its log's lines, merged as the core merges them.
func (s *fwStandIn) FollowRecords(ctx context.Context, each func(map[string]any), lost func(uint64)) error {
	<-ctx.Done()
	return nil
}
