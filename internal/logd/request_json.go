package logd

import (
	"encoding/json"
	"strconv"
	"time"
)

// appendRequest is json.Marshal of a request with no config or filter, byte for byte, appended to
// b: every submit, which under a flood of new connections carries 500 connection records at a time.
// encoding/json walked each entry by reflection and checked each Fields' own output again, and was
// most of the cost of sending to logd. ok is false for what this doesn't write (a config, a filter,
// or a time JSON can't hold), which the caller then marshals as before.
func appendRequest(b []byte, r *Request) (_ []byte, ok bool) {
	if r.Config != nil || r.Filter != nil {
		return b, false
	}
	start := len(b)
	b = append(b, `{"id":`...)
	b = strconv.AppendUint(b, r.ID, 10)
	b = append(b, `,"op":`...)
	b = AppendJSONString(b, r.Op)
	if len(r.Entries) > 0 {
		b = append(b, `,"entries":[`...)
		for i := range r.Entries {
			if i > 0 {
				b = append(b, ',')
			}
			if b, ok = appendEntry(b, &r.Entries[i]); !ok {
				return b[:start], false
			}
		}
		b = append(b, ']')
	}
	if r.Durable {
		b = append(b, `,"durable":true`...)
	}
	if r.Action != "" {
		b = append(b, `,"action":`...)
		b = AppendJSONString(b, r.Action)
	}
	if r.Verb != "" {
		b = append(b, `,"verb":`...)
		b = AppendJSONString(b, r.Verb)
	}
	if r.Asker != "" {
		b = append(b, `,"asker":`...)
		b = AppendJSONString(b, r.Asker)
	}
	return append(b, '}'), true
}

// appendEntry is json.Marshal of an entry. A time outside the years 0 to 9999 is one JSON refuses,
// so it isn't written here.
func appendEntry(b []byte, e *Entry) ([]byte, bool) {
	if y := e.Time.Year(); y < 0 || y > 9999 {
		return b, false
	}
	b = append(b, `{"id":`...)
	b = strconv.AppendUint(b, e.ID, 10)
	b = append(b, `,"time":"`...)
	b = e.Time.AppendFormat(b, time.RFC3339Nano)
	b = append(b, `","source":`...)
	b = AppendJSONString(b, e.Source)
	b = append(b, `,"topic":`...)
	b = AppendJSONString(b, e.Topic)
	b = append(b, `,"severity":`...)
	b = AppendJSONString(b, e.Severity.String())
	b = append(b, `,"facility":`...)
	b = strconv.AppendInt(b, int64(e.Facility), 10)
	str := func(k, v string) {
		if v != "" {
			b = append(b, k...)
			b = AppendJSONString(b, v)
		}
	}
	str(`,"host":`, e.Host)
	str(`,"program":`, e.Program)
	if e.PID != 0 {
		b = append(b, `,"pid":`...)
		b = strconv.AppendInt(b, int64(e.PID), 10)
	}
	if e.UID != nil {
		b = append(b, `,"uid":`...)
		b = strconv.AppendInt(b, int64(*e.UID), 10)
	}
	str(`,"object":`, e.Object)
	str(`,"event":`, e.Event)
	b = append(b, `,"message":`...)
	b = AppendJSONString(b, e.Message)
	if len(e.Fields) > 0 {
		b = append(b, `,"fields":`...)
		b = e.Fields.appendJSON(b)
	}
	return append(b, '}'), true
}

// marshalRequest is a request as one line's JSON, in buf's space where it can.
func marshalRequest(buf []byte, r *Request) ([]byte, error) {
	if b, ok := appendRequest(buf[:0], r); ok {
		return b, nil
	}
	return json.Marshal(r)
}
