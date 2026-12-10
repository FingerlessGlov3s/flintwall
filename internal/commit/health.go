package commit

import (
	"context"
	"flintwall.org/flintwall/internal/store"
	"fmt"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// AlarmCounts are the alarms by severity, for the top bar, the login summary and
// /system/health/settings. An acknowledged alarm is counted apart (A-1418).
type AlarmCounts struct {
	Critical     int       `json:"critical"`
	Error        int       `json:"error"`
	Warning      int       `json:"warning"`
	Info         int       `json:"info"`
	Acknowledged int       `json:"acknowledged"`
	Highest      string    `json:"highest"`
	LastChange   time.Time `json:"last-change,omitempty"`
}

// severityOf is an alarm's severity as /system/health reads it: what the raise said, else the
// kind's default, else warning.
func severityOf(a Alarm) string { return alarm.SeverityOf(a.Kind, a.Severity) }

// AlarmCountsFor is AlarmCounts for an actor that may read the health, and zero counts for one that may not,
// as the alarm list is.
func (e *Engine) AlarmCountsFor(a Actor) AlarmCounts {
	if !a.CanRead(system.HealthPath) {
		return AlarmCounts{Highest: "none"}
	}
	return e.AlarmCounts()
}

// AlarmCounts counts the alarms. Highest is "none" when no unacknowledged alarm is raised.
func (e *Engine) AlarmCounts() AlarmCounts {
	e.alarmMu.Lock()
	defer e.alarmMu.Unlock()
	c := AlarmCounts{Highest: "none", LastChange: e.alarmChanged}
	top := -1
	for _, a := range e.alarms {
		if c.LastChange.Before(a.Changed) {
			c.LastChange = a.Changed
		}
		if a.Ack != nil {
			c.Acknowledged++
			continue
		}
		sev := severityOf(a)
		switch sev {
		case alarm.Critical:
			c.Critical++
		case alarm.Error:
			c.Error++
		case alarm.Warning:
			c.Warning++
		default:
			c.Info++
		}
		if r := alarm.Rank(sev); r > top {
			top, c.Highest = r, sev
		}
	}
	return c
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// healthRows is /system/health: the alarms, worst first and oldest first within a severity.
func (e *Engine) healthRows() []map[string]any {
	alarms := e.Alarms()
	sort.SliceStable(alarms, func(i, j int) bool {
		ri, rj := alarm.Rank(severityOf(alarms[i])), alarm.Rank(severityOf(alarms[j]))
		if ri != rj {
			return ri > rj
		}
		return alarms[i].Time.Before(alarms[j].Time)
	})
	rows := make([]map[string]any, 0, len(alarms))
	for _, a := range alarms {
		ent, _ := alarm.Lookup(a.Kind)
		obj := alarm.ObjectOf(a.Kind)
		link := obj
		if row := alarm.RowOf(a.Kind); row != "" && obj != "" {
			if o := e.reg.Object(obj); o != nil && o.Kind != schema.Singleton {
				link = obj + "/" + row
			}
		}
		r := map[string]any{"id": a.Kind, "severity": severityOf(a), "cause": a.Detail, "since": stamp(a.Time), "changed": stamp(a.Changed),
			"object": obj, "link": link, "source": ent.Source, "help": ent.Help, "acknowledged": a.Ack != nil,
			"acknowledged-by": "", "acknowledged-at": "", "comment": "", "not-read-since": stamp(a.NotReadSince)}
		if a.Ack != nil {
			r["acknowledged-by"], r["acknowledged-at"], r["comment"] = a.Ack.User, stamp(a.Ack.Time), a.Ack.Comment
		}
		rows = append(rows, r)
	}
	return rows
}

// healthStatus is /system/health/settings' status.
func (e *Engine) healthStatus() map[string]any {
	c := e.AlarmCounts()
	peer := "not a pair"
	if f := e.peerHealth.Load(); f != nil {
		peer = (*f)()
	}
	return map[string]any{"peer": peer, "count-critical": c.Critical, "count-error": c.Error, "count-warning": c.Warning, "count-info": c.Info,
		"acknowledged": c.Acknowledged, "highest": c.Highest, "last-change": stamp(c.LastChange)}
}

// healthHistoryMax is how many rows the history view holds at most, newest first.
var healthHistoryMax = 1000

// healthHistory is /system/health/history, from the audit log's alarm entries, newest first.
func (e *Engine) healthHistory(query map[string]string) ([]map[string]any, error) {
	e.takeAudit()
	var since time.Time
	if s := query["since"]; s != "" {
		var err error
		if since, err = time.Parse(time.RFC3339, s); err != nil {
			return nil, refuse(ErrInvalid, "E-TYPE", "type", system.HealthHistoryPath, "since: a time such as 2026-01-02T15:04:05Z")
		}
	}
	// The scan picks the alarm entries and keeps the newest page of them: the log may be far larger than
	// memory is willing to hold, and any reader of the view may ask.
	entries, err := e.audit.ReadFiltered(store.AuditFilter{Event: "alarm", From: since, Field: query["kind"], Newest: healthHistoryMax})
	if err != nil {
		return nil, err
	}
	events := map[string]string{"alarm.raised": "raised", "alarm.cleared": "cleared", "alarm.severity": "severity",
		"alarm.acknowledged": "acknowledged", "alarm.unacknowledged": "unacknowledged"}
	rows := []map[string]any{}
	for i := len(entries) - 1; i >= 0; i-- {
		en := entries[i]
		ev, ok := events[en.Event]
		if !ok || en.Time.Before(since) || (query["kind"] != "" && query["kind"] != en.Field) {
			continue
		}
		sev := en.New
		if ev == "cleared" || ev == "acknowledged" || ev == "unacknowledged" {
			sev = ""
		}
		user := en.User
		if user == "" {
			user = "system"
		}
		rows = append(rows, map[string]any{"id": en.Seq, "time": stamp(en.Time), "kind": en.Field, "event": ev, "severity": sev, "detail": en.Detail, "user": user})
	}
	return rows, nil
}

// Acknowledge mutes an alarm until it clears or its severity rises above what it is now (A-1418).
func (e *Engine) Acknowledge(a Actor, id, comment string) (map[string]any, error) {
	return e.setAck(a, id, true, comment)
}

// Unacknowledge undoes an acknowledgement.
func (e *Engine) Unacknowledge(a Actor, id string) (map[string]any, error) {
	return e.setAck(a, id, false, "")
}

func (e *Engine) setAck(a Actor, id string, on bool, comment string) (map[string]any, error) {
	e.alarmMu.Lock()
	var sev string
	found := false
	var now Alarm
	for i := range e.alarms {
		if e.alarms[i].Kind != id {
			continue
		}
		found = true
		sev = severityOf(e.alarms[i])
		if on {
			e.alarms[i].Ack = &Ack{User: a.User, Time: e.now().UTC(), Comment: comment, Severity: sev}
		} else {
			e.alarms[i].Ack = nil
		}
		e.saveAlarms()
		e.alarmChanged = e.now().UTC()
		now = e.alarms[i]
	}
	changed := e.alarmChanged
	e.alarmMu.Unlock()
	if !found {
		return nil, refuse(ErrNotFound, "E-HEALTH-1", "not-raised", system.HealthPath, fmt.Sprintf("no alarm %s is raised", id))
	}
	event := "alarm.unacknowledged"
	if on {
		event = "alarm.acknowledged"
	}
	// Outside the lock: a failed audit write raises an alarm of its own.
	en := a.entry(event)
	en.Path, en.Field, en.New, en.Result, en.Detail = system.HealthPath, id, sev, "success", comment
	if !on {
		en.New, en.Detail = "", id
	}
	e.mustAudit(en)
	e.log.Info(strings.Replace(event, "alarm.", "alarm ", 1), "topic", "alarm", "kind", id, "by", a.User, "severity", sev)
	// On the event socket too, as a raise and a clear are: an acknowledgement takes the alarm out of every
	// page's count at once, not at its next read (A-4372).
	e.bus.publish(Event{Kind: event, Time: changed, Path: system.HealthPath, Data: map[string]any{"alarm": withSeverity(now, severityOf(now))}})
	return map[string]any{"id": id, "severity": sev}, nil
}

// healthAction runs the actions of /system/health.
func (e *Engine) healthAction(ctx context.Context, a Actor, name string, args map[string]any) (map[string]any, error) {
	id, _ := args["id"].(string)
	switch name {
	case "acknowledge":
		comment, _ := args["comment"].(string)
		return e.Acknowledge(a, strings.TrimSpace(id), comment)
	case "unacknowledge":
		return e.Unacknowledge(a, strings.TrimSpace(id))
	case "support-bundle":
		deliver, _ := args["deliver"].(string)
		return e.SupportBundle(ctx, a, deliver == "inline")
	}
	return nil, refuse(ErrNotFound, "E-ACTION", "unknown-action", system.HealthPath, "this object has no such action")
}
