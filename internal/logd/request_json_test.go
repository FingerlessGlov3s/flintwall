package logd

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

// A submit is written by hand (appendRequest), and must be byte for byte what encoding/json writes,
// as logd reads it with encoding/json: every field of an entry, set and unset, odd strings, times in
// other zones and with no fraction, and the request's own fields. A request this doesn't write (a
// config, a filter, a year JSON can't hold) goes to encoding/json, and is the same by definition: the
// control is that appendRequest says so.
func TestRequestJSONIsEncodingJSONs(t *testing.T) {
	values := []string{"", "connection-start", "192.0.2.10:40000", "[2001:db8::10]:5353", `say "hi"`, `back\slash`, "<script>&",
		"tab\there", "line\nbreak", "\x00\x1f", "Société Example", "日本", "emoji 🙂", "sep arator", "bad \xff utf-8", "del\x7f"}
	zone := time.FixedZone("test", -(3*3600 + 30*60))
	times := []time.Time{
		time.Date(2026, 11, 11, 21, 4, 5, 123456789, time.UTC),
		time.Date(2026, 11, 11, 21, 4, 5, 0, time.UTC),
		time.Date(2026, 1, 2, 3, 4, 5, 120000000, zone),
		{},
	}
	uid, neg := 1000, -1
	var reqs []Request
	for i, v := range values {
		e := Entry{
			ID: uint64(i) * 7919, Time: times[i%len(times)], Source: v, Topic: "connection", Severity: Severity(i%10 - 1), Facility: i,
			Host: v, Program: "flintwalld", PID: i * 13, Object: v, Event: v, Message: v + " message",
			Fields: Fields{{K: "record", V: "1"}, {K: v, V: v}},
		}
		switch i % 3 {
		case 0:
			e.UID = &uid
		case 1:
			e.UID = &neg
		}
		bare := Entry{Time: times[(i+1)%len(times)], Message: v}
		reqs = append(reqs,
			Request{ID: uint64(i), Op: "submit", Entries: []Entry{e, bare}, Durable: i%2 == 0},
			Request{ID: uint64(i), Op: v, Action: v, Verb: v},
		)
	}
	reqs = append(reqs, Request{Op: "submit"}, Request{Op: "submit", Entries: []Entry{}})
	for _, r := range reqs {
		got, ok := appendRequest(nil, &r)
		want, err := json.Marshal(r)
		if !ok || err != nil {
			t.Fatalf("appendRequest %v, encoding/json %v, for %+v", ok, err, r)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("\n got  %s\n want %s", got, want)
		}
		// The space given is used, from its start, whatever it held.
		again, _ := marshalRequest([]byte("left over from before"), &r)
		if !bytes.Equal(again, want) {
			t.Errorf("with old space:\n got  %s\n want %s", again, want)
		}
	}
	for name, r := range map[string]Request{
		"config":     {Op: "set-config", Config: &Config{}},
		"filter":     {Op: "read", Filter: &Filter{Limit: 3}},
		"year 10000": {Op: "submit", Entries: []Entry{{Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}}},
	} {
		if _, ok := appendRequest(nil, &r); ok {
			t.Errorf("%s: appendRequest should leave it to encoding/json", name)
		}
	}
}

func BenchmarkSubmitJSON(b *testing.B) {
	es := make([]Entry, 500)
	for i := range es {
		es[i] = Entry{Time: time.Now(), Topic: "connection", Severity: Info, Facility: 3, Program: "flintwalld", Event: "connection-start", Message: "connection",
			Fields: Fields{{"record", "123456"}, {"event", "connection-start"}, {"from-zone", "LAN"}, {"to-zone", "WAN"}, {"rule", "lan-iperf"},
				{"nat", "none"}, {"protocol", "tcp"}, {"src", "192.0.2.2:40000"}, {"dst", "198.51.100.2:5201"}, {"verdict", "accepted"}, {"connection-id", "3456789012"}}}
	}
	r := Request{ID: 1, Op: "submit", Entries: es}
	b.Run("encoding-json", func(b *testing.B) {
		for range b.N {
			_, _ = json.Marshal(r)
		}
	})
	b.Run("by-hand", func(b *testing.B) {
		var buf []byte
		for range b.N {
			buf, _ = marshalRequest(buf, &r)
		}
	})
}
