package update

import (
	"context"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// Run checks for releases on the schedule, and keeps the status and the alarms current, until ctx
// ends. env is how it reaches the running config and asks for a reconcile.
func (s *Subsystem) Run(ctx context.Context, env *recon.ActionEnv) {
	if s.inert() {
		return
	}
	s.mu.Lock()
	s.base = ctx
	s.mu.Unlock()
	if s.o.ExecUpdater != nil {
		s.sweep()
	}
	tick := time.NewTicker(s.o.Tick)
	defer tick.Stop()
	refresh := time.NewTicker(s.o.AlertEvery)
	defer refresh.Stop()
	s.recoverFlow(ctx, env)
	s.Tick(ctx, env)
	s.refreshAlerts(ctx, env)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.Tick(ctx, env)
		case <-refresh.C:
			// fw-update's own alarms and the clock's thresholds change without a check.
			s.refreshStatus(ctx)
			s.recoverAgain(ctx, env)
			s.refreshAlerts(ctx, env)
		}
	}
}

// syncSchedule makes the box's slot fit the check-interval: picked at random the first time, and
// again when the interval changes, and kept in flow.json. It also notes when the core first ran, and
// at the first look after a start arranges the catch-up check when the last good one is older than
// the interval. The caller holds s.mu.
func (s *Subsystem) syncSchedule(st Settings, now time.Time, lastOK time.Time) {
	s.loadFlow()
	changed := false
	if s.flow.First.IsZero() {
		s.flow.First, changed = now, true
	}
	iv := int64(st.Interval / time.Second)
	if iv > 0 && (s.flow.Interval != iv || s.flow.Offset < 0 || s.flow.Offset >= iv) {
		s.flow.Interval, s.flow.Offset = iv, int64(PickOffset(s.o.Rand, st.Interval)/time.Second)
		changed = true
		s.o.Log.Info("update check slot picked", "interval", st.Interval, "offset", time.Duration(s.flow.Offset)*time.Second)
	}
	if s.flow.LastAttempt.IsZero() {
		s.flow.LastAttempt, changed = now, true
	}
	if !s.started {
		s.started = true
		last := s.flow.LastOK
		if lastOK.After(last) {
			last = lastOK
		}
		if last.IsZero() || now.Sub(last) >= st.Interval {
			s.catchup = now.Add(CatchupDelay(s.o.Rand))
		}
	}
	if changed {
		s.saveFlow()
	}
}

// Tick looks at the schedule once and runs a check if one is due.
func (s *Subsystem) Tick(ctx context.Context, env *recon.ActionEnv) {
	if s.inert() || env == nil || env.Running == nil {
		return
	}
	s.flowTick(ctx, env)
	st, ok := settingsOf(env.Running())
	if !ok || st.Channel == "none" || st.Interval <= 0 {
		return
	}
	if _, bad := s.sources(st); bad != "" {
		return
	}
	now := s.o.Now()
	s.mu.Lock()
	var lastOK time.Time
	if s.snap.St != nil && s.snap.St.Check != nil && s.snap.St.Check.OK {
		lastOK = s.snap.St.Check.Time
	}
	s.syncSchedule(st, now, lastOK)
	d := Decide(Input{Now: now, Mono: s.o.Mono(), LastAttempt: s.flow.LastAttempt, LastMono: s.lastMono, HaveMono: s.haveMono,
		RetryAt: s.flow.RetryAt, CatchupAt: s.catchup, Interval: st.Interval,
		Offset: time.Duration(s.flow.Offset) * time.Second})
	if d.ResetLast {
		s.flow.LastAttempt = now
		s.saveFlow()
	}
	s.mu.Unlock()
	if !d.Run {
		return
	}
	if _, err := s.RunCheck(ctx, env, st, d.Why); err != nil {
		s.o.Log.Warn("scheduled update check", "why", d.Why, "error", err)
	}
}
