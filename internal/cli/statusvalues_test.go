package cli

import (
	"encoding/json"
	"testing"
	"time"
)

func withNow(t *testing.T, now time.Time) {
	old, oldEnv := nowFunc, envFunc
	nowFunc = func() time.Time { return now }
	envFunc = func(k string) string {
		if k == "LANG" {
			return "C"
		}
		return ""
	}
	t.Cleanup(func() { nowFunc, envFunc = old, oldEnv })
}

// Each typed status kind is written from its type, in a detail view, in a table cell, and plain for
// comparing. print json is not affected: it prints the reply as it came.
func TestStatusKindsText(t *testing.T) {
	now := time.Date(2026, 11, 24, 13, 12, 0, 0, time.Local)
	withNow(t, now)
	hour := now.Add(-3*time.Hour - 12*time.Minute).UTC().Format(time.RFC3339)
	old := now.Add(-50 * time.Hour).UTC().Format(time.RFC3339)
	n := func(s string) json.Number { return json.Number(s) }
	for _, c := range []struct {
		name         string
		t            TypeMeta
		v            any
		detail, cell string
		plain        string
	}{
		{"bytes", TypeMeta{Kind: "counter", Unit: "bytes"}, n("1298000000"), "1.21 GiB", "1.21 GiB", "1298000000"},
		{"bytes small", TypeMeta{Kind: "counter", Unit: "bytes"}, n("512"), "512 B", "512 B", "512"},
		// A packet size is a whole number, never 1.46 KiB (A-4880), and bytes still scale beside it.
		{"mtu", TypeMeta{Kind: "gauge", Unit: "bytes-whole"}, n("1500"), "1500", "1500", "1500"},
		{"jumbo mtu", TypeMeta{Kind: "gauge", Unit: "bytes-whole"}, n("9000"), "9000", "9000", "9000"},
		{"mtu of 1 KiB", TypeMeta{Kind: "gauge", Unit: "bytes-whole"}, n("1024"), "1024", "1024", "1024"},
		{"bits", TypeMeta{Kind: "gauge", Unit: "bits"}, n("890000000"), "890 Mbit", "890 Mbit", "890000000"},
		{"bit/s", TypeMeta{Kind: "gauge", Unit: "bit/s"}, n("94200000"), "94.2 Mbit/s", "94.2 Mbit/s", "94200000"},
		{"packet/s", TypeMeta{Kind: "gauge", Unit: "packet/s"}, n("1200"), "1.20 kpacket/s", "1.20 kpacket/s", "1200"},
		{"packets", TypeMeta{Kind: "counter", Unit: "packets"}, n("1234567"), "1234567", "1,234,567", "1234567"},
		{"percent", TypeMeta{Kind: "gauge", Unit: "percent"}, n("41"), "41 %", "41 %", "41"},
		{"celsius ascii", TypeMeta{Kind: "gauge", Unit: "celsius", Places: 1}, 52.5, "52.5 C", "52.5 C", "52.5"},
		{"timespan", TypeMeta{Kind: "timespan", Unit: "s"}, n("353580"), "4d2h13m", "4d2h13m", "353580"},
		{"timespan ms", TypeMeta{Kind: "timespan", Unit: "ms"}, n("1500"), "1s500ms", "1s500ms", "1500"},
		{"unlimited", TypeMeta{Kind: "timespan", Unit: "s", Values: []string{"unlimited"}}, "unlimited", "unlimited", "unlimited", "unlimited"},
		{"time within a day", TypeMeta{Kind: "time"}, hour, now.Add(-3*time.Hour - 12*time.Minute).In(time.Local).Format("2006-01-02 15:04:05"), "3h12m ago", hour},
		{"time over a day", TypeMeta{Kind: "time"}, old, now.Add(-50 * time.Hour).In(time.Local).Format("2006-01-02 15:04:05"), now.Add(-50 * time.Hour).In(time.Local).Format("2006-01-02"), old},
		{"state", TypeMeta{Kind: "state", Values: []string{"up"}}, "up", "up", "up", "up"},
		{"ip list", TypeMeta{Kind: "list", Elem: &TypeMeta{Kind: "ip"}}, []any{"192.0.2.1", "2001:db8::1"}, "192.0.2.1,2001:db8::1", "192.0.2.1,2001:db8::1", "192.0.2.1,2001:db8::1"},
		{"counter list", TypeMeta{Kind: "list", Elem: &TypeMeta{Kind: "counter", Unit: "bytes"}}, []any{n("2048")}, `"2.00 KiB"`, `"2.00 KiB"`, "2048"},
		// A clock in MHz at the least, GHz with one decimal from 1000 MHz, never kHz (A-4663).
		{"hz below a GHz", TypeMeta{Kind: "gauge", Unit: "hz"}, n("599976000"), "600 MHz", "600 MHz", "599976000"},
		{"hz a GHz and more", TypeMeta{Kind: "gauge", Unit: "hz"}, n("2400000000"), "2.4 GHz", "2.4 GHz", "2400000000"},
		{"hz just under", TypeMeta{Kind: "gauge", Unit: "hz"}, n("999400000"), "999 MHz", "999 MHz", "999400000"},
		{"ratio", TypeMeta{Kind: "gauge", Unit: "ratio", Places: 2}, 1.31, "1.31x", "1.31x", "1.31"},
		// A record is its parts as name=value, each by its type, in the declared order (A-4660).
		{"record", TypeMeta{Kind: "record", Fields: []StatusField{{Name: "name", Type: TypeMeta{Kind: "string"}}, {Name: "used", Type: TypeMeta{Kind: "gauge", Unit: "bytes"}}}},
			map[string]any{"used": n("52695040"), "name": "zroot/data"}, `name=zroot/data used="50.3 MiB"`, `name=zroot/data used="50.3 MiB"`, `{"name":"zroot/data","used":52695040}`},
		{"record list", TypeMeta{Kind: "list", Elem: &TypeMeta{Kind: "record", Fields: []StatusField{{Name: "core", Type: TypeMeta{Kind: "id"}}, {Name: "frequency", Type: TypeMeta{Kind: "gauge", Unit: "hz"}}}}},
			[]any{map[string]any{"core": n("0"), "frequency": n("599976000")}, map[string]any{"core": n("1")}}, `core=0 frequency="600 MHz"; core=1`, `core=0 frequency="600 MHz"; core=1`, `"{\"core\":0,\"frequency\":599976000}","{\"core\":1}"`},
	} {
		if got := valueText(c.t, c.v); got != c.detail {
			t.Errorf("%s detail: %q, want %q", c.name, got, c.detail)
		}
		if got := cellText(c.t, c.v); got != c.cell {
			t.Errorf("%s cell: %q, want %q", c.name, got, c.cell)
		}
		if got := plainText(c.t, c.v); got != c.plain {
			t.Errorf("%s plain: %q, want %q", c.name, got, c.plain)
		}
	}
	// A value that is absent is empty, not 0.
	if got := valueText(TypeMeta{Kind: "counter", Unit: "bytes"}, nil); got != "" {
		t.Errorf("absent: %q", got)
	}
}

// where and sort compare typed values by number, duration and instant. Each term has a row that
// must not match it, and the positive control is the row that must.
func TestWhereOnTypedStatus(t *testing.T) {
	now := time.Date(2026, 11, 24, 13, 0, 0, 0, time.UTC)
	withNow(t, now)
	up := TypeMeta{Kind: "timespan", Unit: "s"}
	rx := TypeMeta{Kind: "counter", Unit: "bytes"}
	rate := TypeMeta{Kind: "gauge", Unit: "bit/s"}
	at := TypeMeta{Kind: "time"}
	recent := now.Add(-20 * time.Minute).Format(time.RFC3339)
	older := now.Add(-3 * time.Hour).Format(time.RFC3339)
	row := func(upv, rxv, ratev, atv any) Row {
		return Row{"uptime": {Type: up, Value: upv}, "rx-bytes": {Type: rx, Value: rxv}, "rx-rate": {Type: rate, Value: ratev}, "last-change": {Type: at, Value: atv}}
	}
	for _, c := range []struct {
		term string
		row  Row
		want bool
	}{
		{"uptime>1d", row(json.Number("90000"), nil, nil, nil), true},
		{"uptime>1d", row(json.Number("3600"), nil, nil, nil), false},
		{"uptime<=1h", row(json.Number("3600"), nil, nil, nil), true},
		{"uptime=unlimited", row("unlimited", nil, nil, nil), true},
		{"uptime>1d", row("unlimited", nil, nil, nil), true},
		{"uptime>1d", row(nil, nil, nil, nil), false},
		{"rx-bytes>10M", row(nil, json.Number("20971520"), nil, nil), true},
		{"rx-bytes>10M", row(nil, json.Number("1048576"), nil, nil), false},
		{"rx-bytes>=1G", row(nil, json.Number("1073741824"), nil, nil), true},
		{"rx-rate>50M", row(nil, nil, json.Number("94200000"), nil), true},
		{"rx-rate>50M", row(nil, nil, json.Number("49999999"), nil), false},
		{"last-change<1h", row(nil, nil, nil, recent), true},
		{"last-change<1h", row(nil, nil, nil, older), false},
		{"last-change>1h", row(nil, nil, nil, older), true},
		{"last-change<1h", row(nil, nil, nil, nil), false},
	} {
		e, err := ParseWhere(splitWords(c.term))
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.Eval(c.row)
		if err != nil {
			t.Errorf("%s: %v", c.term, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: %v, want %v", c.term, got, c.want)
		}
	}
}

// A sort of typed values is by number, not by the text a person reads: 9 MiB before 10 MiB, 2d before 10d.
func TestSortCompareTyped(t *testing.T) {
	rx := TypeMeta{Kind: "counter", Unit: "bytes"}
	if n, err := compare(rx, plainText(rx, json.Number("9437184")), plainText(rx, json.Number("10485760"))); err != nil || n >= 0 {
		t.Errorf("9M vs 10M: %d %v", n, err)
	}
	up := TypeMeta{Kind: "timespan", Unit: "s"}
	if n, _ := compare(up, "172800", "864000"); n >= 0 {
		t.Errorf("2d vs 10d: %d", n)
	}
	if n, _ := compare(up, "864000", "172800"); n <= 0 {
		t.Errorf("10d vs 2d: %d", n)
	}
}

// A-5407, lab 8 finding 6. A time in a table is an age against this process's own clock, the box's, as it really is
// (no clock set by a test): 16 minutes ago reads 16m ago, and 30 seconds ago is now (the control). The web reads the
// same instant against the box's clock too (ui/src/tz/time.ts, boxNow), so the two agree.
func TestAgeIsReadAgainstTheRealClock(t *testing.T) {
	at := TypeMeta{Kind: "time"}
	if got := cellText(at, time.Now().Add(-16*time.Minute-5*time.Second).UTC().Format(time.RFC3339)); got != "16m ago" {
		t.Errorf("16 minutes ago: %q", got)
	}
	if got := cellText(at, time.Now().Add(-30*time.Second).UTC().Format(time.RFC3339)); got != "now" {
		t.Errorf("control, 30 seconds ago: %q", got)
	}
}