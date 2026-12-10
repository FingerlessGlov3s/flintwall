package commit

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/fwhist"
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/recon/logging"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
)

// The History's live tail on the event socket (A-4805): kind "history", one tail a filter for every page that asks
// for it. A tail is two follows, neither a poll: logd's follow of the firewall topic (the packet log, as the log's
// tail is followed) and the connection log's own follow of its records, merged as a page of the History is
// (fwhist.Live). New rows go out with the log's batches, four times a second; nothing is read while nothing
// happens. A row of a source a subscriber may not read is not sent to them.

// RecordFollowFunc follows the connection log's records, as recon.RecordFollower does.
type RecordFollowFunc func(ctx context.Context, each func(map[string]any), lost func(uint64)) error

// recordFollow is the firewall's follow of its records, or nil with no firewall (a test's core).
func (e *Engine) recordFollow() RecordFollowFunc {
	if e == nil || e.graph == nil {
		return nil
	}
	rf := e.graph.RecordFollower()
	if rf == nil {
		return nil
	}
	return rf.FollowRecords
}

// SetRecordFollow sets how the connection log is followed; tests give their own.
func (r *PushReg) SetRecordFollow(f RecordFollowFunc) {
	r.mu.Lock()
	r.recFollow = f
	r.mu.Unlock()
}

// CanFollowHistory says whether History subscriptions are served: the box follows its log and its records.
func (r *PushReg) CanFollowHistory() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.follow != nil && r.recFollow != nil
}

type histFollow struct {
	key    string
	q      fwhist.Query
	subs   map[*pushSub]struct{}
	cancel context.CancelFunc
	live   *fwhist.Live
	// out is the rows made and not yet handed to the subscribers; dropped what was cut from it.
	out     []map[string]any
	dropped uint64
}

// HistoryQuery is a history subscription's query in its one form: the filters, never a time or a page.
func HistoryQuery(query string) (string, error) {
	vals, err := url.ParseQuery(query)
	if err != nil {
		return "", err
	}
	for _, k := range []string{"from", "until", "after", "limit", "sort", "fields"} {
		vals.Del(k)
	}
	m := map[string]string{}
	for k, v := range vals {
		if len(v) > 0 {
			m[k] = v[0]
		}
	}
	if _, err := fwhist.QueryOf(m); err != nil {
		return "", err
	}
	return vals.Encode(), nil
}

func (ps *PushSock) subscribeHistory(req PushReq, a Actor) {
	r := ps.r
	r.mu.Lock()
	read, follow, rec := r.read, r.follow, r.recFollow
	r.mu.Unlock()
	if read == nil || follow == nil || rec == nil {
		ps.Refuse("history", req.ID, 501, "E-EVENTS-4", "the history can't be followed on this box's socket: the page reads it instead")
		return
	}
	q := req.Query
	if q != "" {
		q += "&"
	}
	ctx, cancel := context.WithTimeout(context.Background(), pushComputeTimeout)
	st, body := read(ctx, a, fwschema.HistoryPath, q+"limit=1")
	cancel()
	if st != 200 {
		ps.sendError("history", req.ID, st, body)
		return
	}
	vals, _ := url.ParseQuery(req.Query)
	m := map[string]string{}
	for k, v := range vals {
		m[k] = v[0]
	}
	hq, _ := fwhist.QueryOf(m)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := ps.subs[req.ID]; ok {
		r.dropLocked(ps, req.ID)
	}
	if len(ps.subs) >= MaxPushSubsPerSocket || r.sessionSubsLocked(ps.sock.actor) >= MaxPushSubsPerSession {
		ps.out = append(ps.out, refusal("history", req.ID, "E-EVENTS-3", "this page already has the most live reads it may hold; the window reads by itself instead"))
		ps.signal()
		return
	}
	sub := &pushSub{ps: ps, id: req.ID, kind: "history", every: pushTick, lastGen: -1, actor: a}
	h := r.hists[req.Query]
	if h == nil {
		if len(r.hists)+len(r.follows) >= MaxPushFollows {
			ps.out = append(ps.out, refusal("history", req.ID, "E-EVENTS-3", "the box already follows the most logs it does for live tails; the window reads by itself instead"))
			ps.signal()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		h = &histFollow{key: req.Query, q: hq, subs: map[*pushSub]struct{}{}, cancel: cancel, live: fwhist.NewLive()}
		r.hists[req.Query] = h
		go r.runHistory(ctx, h, follow, rec)
	} else {
		sub.notice = []byte(`"live":true`)
	}
	h.subs[sub] = struct{}{}
	sub.h = h
	ps.subs[req.ID] = sub
	r.ensureLoopLocked()
	ps.signal()
}

// runHistory runs a tail's two follows until it is ended, each started again after a pause when it stops.
func (r *PushReg) runHistory(ctx context.Context, h *histFollow, follow LogFollowFunc, rec RecordFollowFunc) {
	sf := map[string]string{}
	for _, k := range []string{"src", "dst", "rule", "from-zone", "to-zone"} {
		if v := h.q.Filter[k]; v != "" {
			sf[k] = v
		}
	}
	keepLine := func(l fwhist.Line) bool { return fwhist.Keep(fwhist.LineRow(l), sf) }
	r.histNotice(h, []byte(`"live":true`))
	again := func(name string, run func() error) {
		wait := time.Second
		for ctx.Err() == nil {
			began := r.clock()
			err := run()
			if ctx.Err() != nil {
				return
			}
			msg := "the history's follow of " + name + " ended"
			if err != nil {
				msg += ": " + err.Error()
			}
			r.histNotice(h, append([]byte(`"error":`), errObj(503, errBody(503, "E-LOG-9", msg))...))
			if r.clock().Sub(began) > time.Minute {
				wait = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = min(2*wait, 30*time.Second)
		}
	}
	go again("the packet log", func() error {
		f := logd.Filter{Topics: []string{"firewall"}, Since: r.clock().Add(-time.Second), Limit: logBurst}
		if v := sf["rule"]; v != "" {
			f.Object = v
		}
		return follow(ctx, f, func(e logd.Entry) {
			l, ok := fwhist.LineOf(logging.Row(e))
			if !ok || !keepLine(l) {
				return
			}
			r.mu.Lock()
			h.out = append(h.out, h.live.Line(l, r.now())...)
			r.trimHistLocked(h)
			r.mu.Unlock()
		}, func(n uint64) { r.histLost(h, n) })
	})
	again("the connection log", func() error {
		// A record that comes live is of a connection that has just begun: it is open.
		open := func(string) (bool, bool) { return true, true }
		return rec(ctx, func(m map[string]any) {
			if !fwhist.Keep(m, sf) {
				return
			}
			r.mu.Lock()
			h.out = append(h.out, h.live.Record(m, open, r.now())...)
			r.trimHistLocked(h)
			r.mu.Unlock()
		}, func(n uint64) { r.histLost(h, n) })
	})
}

func (r *PushReg) trimHistLocked(h *histFollow) {
	if len(h.out) > logBufMax {
		n := len(h.out) - logBufMax
		h.out = h.out[n:]
		h.dropped += uint64(n)
	}
}

func (r *PushReg) histLost(h *histFollow, n uint64) {
	r.mu.Lock()
	h.dropped += n
	r.mu.Unlock()
}

func (r *PushReg) histNotice(h *histFollow, n []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for s := range h.subs {
		s.notice = n
		s.ps.signal()
	}
}

// flushHistory hands each tail's new rows, and the held lines whose wait is over, to its subscribers, as each may
// read them: a row of the connection log to one who may read it, a line's row to one who may read the log, and a
// record's packet log text only to one who may read the log.
func (r *PushReg) flushHistory() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for _, h := range r.hists {
		rows := append(h.out, h.live.Flush(now)...)
		h.out = nil
		if len(rows) == 0 && h.dropped == 0 {
			continue
		}
		var keep []map[string]any
		for _, row := range rows {
			if fwhist.Keep(row, h.q.Filter) || row["kind"] == fwhist.KindEnd {
				keep = append(keep, row)
			}
		}
		full := make([][]byte, len(keep))
		bare := make([][]byte, len(keep))
		for i, row := range keep {
			full[i], _ = json.Marshal(row)
			if row["logged"] != nil || row["log-text"] != nil {
				c := make(map[string]any, len(row))
				for k, v := range row {
					if k != "logged" && !strings.HasPrefix(k, "log-") {
						c[k] = v
					}
				}
				bare[i], _ = json.Marshal(c)
			} else {
				bare[i] = full[i]
			}
		}
		for s := range h.subs {
			if s.ended {
				continue
			}
			recs, lines := s.actor.CanRead(fwschema.LogPath), s.actor.CanRead(system.LogPath)
			for i, row := range keep {
				id, _ := row["id"].(string)
				switch {
				case strings.HasPrefix(id, "p"):
					if lines {
						s.rows = append(s.rows, full[i])
					} else {
						s.withheld++
					}
				case recs && lines:
					s.rows = append(s.rows, full[i])
				case recs:
					s.rows = append(s.rows, bare[i])
				default:
					s.withheld++
				}
			}
			s.skipped += h.dropped
			if len(s.rows) > logBurst {
				n := len(s.rows) - logBurst
				s.rows = s.rows[n:]
				s.skipped += uint64(n)
			}
			s.ps.signal()
		}
		h.dropped = 0
	}
}
