package commit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// Audit forwarding (A-1494). Each appended entry is sent to the logging action named by forward-action,
// straight to it, so no rule can drop it. The core keeps how far it has got in config/state/
// audit-forward.json; while logd can't be reached it holds, and sends what is missing, oldest first,
// when it can. Starting forwarding sends from the moment it is set, not the whole history.

const (
	forwardStateFile = "audit-forward.json"
	forwardBatch     = 100
	// forwardRate is entries per second while catching up.
	forwardRate        = 1000
	forwardBehindCount = 1000
	forwardBehindAge   = 10 * time.Minute
)

type forwardState struct {
	Action string `json:"action"`
	Seq    int64  `json:"seq"`
}

type auditForwarder struct {
	mu      sync.Mutex
	st      forwardState
	loaded  bool
	wake    chan struct{}
	lastErr error
	lastOK  time.Time
}

func (e *Engine) forwarder() *auditForwarder {
	e.fwdMu.Lock()
	defer e.fwdMu.Unlock()
	if e.fwd == nil {
		e.fwd = &auditForwarder{wake: make(chan struct{}, 1)}
	}
	return e.fwd
}

// startForwarding is told of each entry, and wakes the sender. It only signals.
func (e *Engine) startForwarding() {
	f := e.forwarder()
	e.audit.SetOnAppend(func(store.AuditEntry) {
		select {
		case f.wake <- struct{}{}:
		default:
		}
	})
}

// forwardLoop sends until ctx ends.
func (e *Engine) forwardLoop(ctx context.Context) {
	f := e.forwarder()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.wake:
		case <-t.C:
		}
		for e.forwardOnce(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second * forwardBatch / forwardRate):
			}
		}
	}
}

// forwardOnce sends one batch, and says whether there may be more.
func (e *Engine) forwardOnce(ctx context.Context) bool {
	f := e.forwarder()
	action := ""
	if v := e.auditSetting("forward-action").Str(); v != "none" {
		action = v
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.loaded {
		f.loaded = true
		_, _ = e.stateDir.Load(forwardStateFile, &f.st)
	}
	st, _ := e.audit.Status()
	if action == "" || e.opts.ForwardAudit == nil {
		if f.st.Action != "" {
			f.st = forwardState{}
			_ = e.stateDir.Save(forwardStateFile, f.st)
		}
		f.lastErr = nil
		e.clearAlarm("audit-forward-behind")
		return false
	}
	if f.st.Action != action {
		// Newly set, or changed: from now, not the whole history.
		f.st = forwardState{Action: action, Seq: st.LastSeq}
		if err := e.stateDir.Save(forwardStateFile, f.st); err != nil {
			e.log.Error("audit forwarding state can't be saved", "error", err)
		}
	}
	if f.st.Seq < st.FirstSeq-1 {
		// What was not yet sent has been pruned: nothing can send it, and that is said.
		e.log.Warn("audit entries were pruned before they were forwarded", "from", f.st.Seq+1, "to", st.FirstSeq-1)
		f.st.Seq = st.FirstSeq - 1
	}
	batch, err := e.audit.ReadFiltered(store.AuditFilter{After: f.st.Seq, Limit: forwardBatch})
	if err != nil {
		f.lastErr = err
		return false
	}
	if len(batch) == 0 {
		f.lastErr = nil
		e.noteForward(f, st, action)
		return false
	}
	if err := e.opts.ForwardAudit(ctx, action, batch); err != nil {
		f.lastErr = err
		e.noteForward(f, st, action)
		return false
	}
	f.lastErr, f.lastOK = nil, e.now()
	f.st.Seq = batch[len(batch)-1].Seq
	if err := e.stateDir.Save(forwardStateFile, f.st); err != nil {
		e.log.Error("audit forwarding state can't be saved", "error", err)
	}
	e.noteForward(f, st, action)
	return len(batch) == forwardBatch
}

// noteForward raises or clears audit-forward-behind. The caller holds f.mu.
func (e *Engine) noteForward(f *auditForwarder, st store.AuditStatus, action string) {
	state, why := e.forwardAssess(f, st)
	if state == "behind" || state == "unreachable" {
		if why != "" {
			e.raiseAlarm("audit-forward-behind", fmt.Sprintf("the audit log's copy to %s is %s", action, why))
		}
		return
	}
	e.clearAlarm("audit-forward-behind")
}

// forwardAssess is the forward state and, when behind, how far.
func (e *Engine) forwardAssess(f *auditForwarder, st store.AuditStatus) (state, why string) {
	lag := st.LastSeq - f.st.Seq
	if lag < 0 {
		lag = 0
	}
	var age time.Duration
	if lag > 0 {
		if es, err := e.audit.ReadFiltered(store.AuditFilter{After: f.st.Seq, Limit: 1}); err == nil && len(es) == 1 {
			age = e.now().Sub(es[0].Time)
		}
	}
	switch {
	case lag > forwardBehindCount || age > forwardBehindAge:
		why = fmt.Sprintf("%d entries and %s behind", lag, age.Truncate(time.Second))
		if f.lastErr != nil {
			why += ": " + f.lastErr.Error()
			return "unreachable", why
		}
		return "behind", why
	case f.lastErr != nil:
		return "unreachable", ""
	}
	return "current", ""
}

// forwardStatus is the forwarding half of the audit status.
func (e *Engine) forwardStatus() map[string]any {
	f := e.forwarder()
	f.mu.Lock()
	defer f.mu.Unlock()
	if e.auditSetting("forward-action").Str() == "none" || e.opts.ForwardAudit == nil || f.st.Action == "" {
		return map[string]any{"forwarded-seq": f.st.Seq, "forward-state": "off"}
	}
	st, _ := e.audit.Status()
	state, _ := e.forwardAssess(f, st)
	return map[string]any{"forwarded-seq": f.st.Seq, "forward-state": state}
}
