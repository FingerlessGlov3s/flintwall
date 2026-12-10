package schema

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCheckStatusValue(t *testing.T) {
	state := State(StateValue{"running", ToneOK}, StateValue{"stopped", ToneOff})
	ms := Timespan("ms")
	cases := []struct {
		name string
		t    Type
		v    any
		ok   bool
	}{
		{"counter int", Counter("bytes"), int64(12), true},
		{"counter uint64", Counter("packets"), uint64(1 << 40), true},
		{"counter json number", Counter("count"), json.Number("7"), true},
		{"counter string", Counter("bytes"), "12", false},
		{"counter negative", Counter("bytes"), int64(-1), false},
		{"counter float", Counter("bytes"), 1.5, false},
		{"counter null", Counter("bytes"), nil, false},
		{"gauge int", Gauge("count"), 3, true},
		{"gauge float without places", Gauge("celsius"), 52.5, false},
		{"gauge float with places", Gauge("celsius").Places(1), 52.5, true},
		{"gauge too many places", Gauge("celsius").Places(1), 52.55, false},
		{"gauge string", Gauge("count"), "3", false},
		{"timespan seconds", Timespan("s"), 90, true},
		{"timespan unlimited refused", Timespan("s"), "unlimited", false},
		{"timespan unlimited allowed", Timespan("s").OrUnlimited(), "unlimited", true},
		{"timespan other word", Timespan("s").OrUnlimited(), "forever", false},
		{"timespan text", ms, "4d2h", false},
		{"time good", Time, "2026-11-24T10:00:00Z", true},
		{"time empty", Time, "", false},
		{"time offset", Time, "2026-11-24T10:00:00+01:00", false},
		{"time millis on seconds", Time, "2026-11-24T10:00:00.123Z", false},
		{"time millis good", TimeMillis, "2026-11-24T10:00:00.123Z", true},
		{"time number", Time, int64(1), false},
		{"state word", state, "running", true},
		{"state other", state, "paused", false},
		{"state empty", state, "", false},
		{"ipv4", IP, "192.0.2.1", true},
		{"ipv6 canonical", IP, "2001:db8::1", true},
		{"ipv6 uncanonical", IP, "2001:DB8::1", false},
		{"ipv6 expanded", IP, "2001:db8:0:0:0:0:0:1", false},
		{"link-local with zone", LinkIP, "fe80::1%eth0", true},
		{"zone refused on plain ip", IP, "fe80::1%eth0", false},
		{"prefix", Prefix, "2001:db8::/32", true},
		{"prefix uncanonical", Prefix, "2001:DB8::/32", false},
		{"mac", MAC, "02:00:00:00:00:01", true},
		{"bool", Bool, true, true},
		{"bool text", Bool, "yes", false},
		{"list of ip", List(IP, 8), []any{"192.0.2.1", "2001:db8::1"}, true},
		{"list of ip from strings", List(IP, 8), []string{"192.0.2.1"}, true},
		{"list with bad element", List(IP, 8), []any{"192.0.2.1", "2001:DB8::1"}, false},
		{"list not a list", List(IP, 8), "192.0.2.1", false},
		{"string", String(20), "eth0", true},
		{"string takes a scalar", String(20), 5, true},
		{"string list", String(20), []string{"a"}, false},
		{"string map", String(20), map[string]any{}, false},
		{"from network", FromNetwork(String(20)), "host", true},
		{"from network wrong", FromNetwork(Counter("count")), "x", false},
	}
	for _, c := range cases {
		err := CheckStatusValue(c.t, c.v)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
		if err != nil && strings.Contains(err.Error(), "2001") {
			t.Errorf("%s: the error quotes the value: %v", c.name, err)
		}
	}
}

// Positive control: each kind's own example fits it, so the cases above refuse for the right reason.
func TestStatusKindExamplesPass(t *testing.T) {
	for _, ty := range []Type{Counter("bytes"), Gauge("count"), Timespan("s"), Time, TimeMillis, State(StateValue{"up", ToneOK}), IP, Prefix, MAC} {
		ex := ty.Example()
		var v any = ex.Str()
		switch ty.Kind() {
		case "counter", "gauge", "timespan":
			v = ex.Int()
		}
		if err := CheckStatusValue(ty, v); err != nil {
			t.Errorf("%s: its own example %v does not fit: %v", ty.Kind(), v, err)
		}
	}
}

func TestStatusMeta(t *testing.T) {
	m := Timespan("s").OrUnlimited().Meta()
	if m.Kind != "timespan" || m.Unit != "s" || len(m.Values) != 1 || m.Values[0] != "unlimited" {
		t.Errorf("timespan meta = %+v", m)
	}
	m = State(StateValue{"up", ToneOK}, StateValue{"down", ToneError}).Meta()
	if m.Kind != "state" || len(m.States) != 2 || m.States[1].Tone != ToneError {
		t.Errorf("state meta = %+v", m)
	}
	if m := Gauge("celsius").Places(1).Meta(); m.Places != 1 || m.Unit != "celsius" {
		t.Errorf("gauge meta = %+v", m)
	}
	if m := FromNetwork(String(10)).Meta(); !m.Untrusted || m.Kind != "string" {
		t.Errorf("untrusted meta = %+v", m)
	}
	if m := TextTable(10).Meta(); m.Kind != "list" || m.Format != "lines" {
		t.Errorf("text table meta = %+v", m)
	}
	if m := Time.Meta(); m.Precision != "s" {
		t.Errorf("time meta = %+v", m)
	}
}

func TestStateWordsAndDetail(t *testing.T) {
	s := StateWords("running=ok,not needed=off,failed=error").Detailed()
	for _, c := range []struct {
		v  string
		ok bool
	}{{"running", true}, {"not needed", true}, {"failed: no route", true}, {"failed with the last good list", true}, {"failed(1)", true}, {"failedx", false}, {"stopped", false}, {"", false}} {
		if err := CheckStatusValue(s, c.v); (err == nil) != c.ok {
			t.Errorf("%q: %v, want ok=%v", c.v, err, c.ok)
		}
	}
	plain := StateWords("running=ok,failed=error")
	if CheckStatusValue(plain, "failed: no route") == nil || CheckStatusValue(plain, "failed") != nil {
		t.Error("a state with no detail takes only its words")
	}
	if m := s.Meta(); !m.Detail || len(m.States) != 3 || m.States[1].Value != "not needed" || m.States[1].Tone != ToneOff {
		t.Errorf("meta: %+v", m)
	}
	defer func() {
		if recover() == nil {
			t.Error("a tone that is not one of the six was taken")
		}
	}()
	StateWords("running=green")
}

// The older text forms a producer still sends are brought to the type (A-3548); what cannot be is
// returned as it was, for the check to refuse. Each form has the value that must stay refused beside it.
func TestNormalizeStatusValue(t *testing.T) {
	cases := []struct {
		name string
		t    Type
		in   any
		out  any
		keep bool
	}{
		{"time with an offset", Time, "2026-11-24T11:00:00+01:00", "2026-11-24T10:00:00Z", true},
		{"time with a space", Time, "2026-11-24 10:00:00", FormatTime(mustLocal(t, "2026-11-24 10:00:00")), true},
		{"time millis kept in a millis field", TimeMillis, "2026-11-24T10:00:00.123456Z", "2026-11-24T10:00:00.123Z", true},
		{"time empty", Time, "", nil, false},
		{"time never", Time, "never", nil, false},
		{"time Go", Time, time.Date(2026, 11, 24, 12, 0, 0, 0, time.FixedZone("x", 7200)), "2026-11-24T10:00:00Z", true},
		{"time zero Go", Time, time.Time{}, nil, false},
		{"time nonsense stays", Time, "yesterday", "yesterday", true},
		{"timespan text", Timespan("s"), "4d2h13m", int64(353580), true},
		{"timespan Go style", Timespan("s"), "1h2m5s", int64(3725), true},
		{"timespan ms", Timespan("ms"), "1m30s", int64(90000), true},
		{"timespan digits", Timespan("s"), "300", int64(300), true},
		{"timespan Go duration", Timespan("s"), 90 * time.Second, int64(90), true},
		{"timespan forever", Timespan("s").OrUnlimited(), "forever", "unlimited", true},
		{"timespan forever refused where not allowed", Timespan("s"), "forever", "forever", true},
		{"timespan empty", Timespan("s"), "", nil, false},
		{"gauge text", Gauge("count"), "42", int64(42), true},
		{"gauge empty", Gauge("count"), "", nil, false},
		{"ipv6 uncanonical", IP, "2001:DB8::1", "2001:db8::1", true},
		{"ipv4", IP, "192.0.2.1", "192.0.2.1", true},
		{"ip empty", IP, "", nil, false},
		{"ip nonsense stays", IP, "not an address", "not an address", true},
		{"prefix uncanonical", Prefix, "2001:DB8::/32", "2001:db8::/32", true},
		{"bool yes", Bool, "yes", true, true},
		{"bool no", Bool, "no", false, true},
		{"bool empty", Bool, "", nil, false},
		{"state empty", StateWords("up=ok"), "", nil, false},
		{"gauge unknown", Gauge("count"), "unknown", nil, false},
		{"gauge with a unit", Gauge("bytes"), "0 bytes", int64(0), true},
		{"zero address", IP, "invalid IP", nil, false},
		{"timespan seconds with a fraction", Timespan("s"), "7.123", int64(7), true},
		{"state unknown stays a word", StateWords("unknown=unknown,up=ok"), "unknown", "unknown", true},
		{"json nil map", JSON(10), map[string]int(nil), nil, false},
		{"string kept", String(10), "", "", true},
	}
	for _, c := range cases {
		got, keep := NormalizeStatusValue(c.t, c.in)
		if keep != c.keep || (keep && got != c.out) {
			t.Errorf("%s: %v %v, want %v %v", c.name, got, keep, c.out, c.keep)
		}
	}
	if _, keep := NormalizeStatusValue(JSON(10), map[string]int{}); !keep {
		t.Error("an empty map is a value, not an absent one")
	}
	// A list is normalised element by element, and an element that is not known goes.
	got, keep := NormalizeStatusValue(List(IP, 4), []string{"2001:DB8::1", "", "192.0.2.1"})
	l, _ := got.([]any)
	if !keep || len(l) != 2 || l[0] != "2001:db8::1" || l[1] != "192.0.2.1" {
		t.Errorf("list: %v", got)
	}
	// Wrapped as untrusted, the type under it decides.
	if got, _ := NormalizeStatusValue(FromNetwork(Gauge("count")), "7"); got != int64(7) {
		t.Errorf("untrusted: %v", got)
	}
}

func mustLocal(t *testing.T, s string) time.Time {
	p, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The id kind (R8-RUNNING-ID-1): a whole number, 0 or more. Its own example fits (the control), and a
// negative number, a fraction and text do not.
func TestIDKindTakesOnlyWholeNumbers(t *testing.T) {
	if err := CheckStatusValue(ID, ID.Example().Int()); err != nil {
		t.Errorf("its own example does not fit: %v", err)
	}
	for _, bad := range []any{-1, 1.5, "7a", true, nil} {
		if CheckStatusValue(ID, bad) == nil {
			t.Errorf("%v fits an id", bad)
		}
	}
	if m := ID.Meta(); m.Kind != "id" || m.Unit != "" {
		t.Errorf("meta = %+v", m)
	}
	// A number written as text is brought to the number, as for a gauge.
	if v, keep := NormalizeStatusValue(ID, "42"); !keep || v != int64(42) {
		t.Errorf("42 as text: %v %v", v, keep)
	}
	if _, keep := NormalizeStatusValue(ID, "unknown"); keep {
		t.Error("unknown is kept as an id")
	}
}

// Never is the unlimited word for a length of time that may have no end, and not knowing for one
// that may not. The control is the second case.
func TestNeverIsUnlimitedWhereTheTypeMaySayIt(t *testing.T) {
	if v, keep := NormalizeStatusValue(Timespan("s").OrUnlimited(), "never"); !keep || v != Unlimited {
		t.Errorf("never for a timespan that may be unlimited: %v %v", v, keep)
	}
	if _, keep := NormalizeStatusValue(Timespan("s"), "never"); keep {
		t.Error("never is kept for a timespan with no unlimited")
	}
	if v, keep := NormalizeStatusValue(Timespan("s").OrUnlimited(), "90"); !keep || v != int64(90) {
		t.Errorf("90: %v %v", v, keep)
	}
}
