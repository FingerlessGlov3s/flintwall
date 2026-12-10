package system_test

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

func upd(f map[string]any) row { return row{system.UpdatePath, schema.SingletonID, f} }

func normalizes(t *testing.T, field string, v any) error {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	_, err = reg.Object(system.UpdatePath).Field(field).Type.Normalize(v)
	return err
}

// A source is a base URL with a host and nothing else: no credentials, which would sit in the
// config and the process list, no query, no other scheme. Each refusal has an accepted URL beside it.
func TestUpdateSources(t *testing.T) {
	for _, ok := range []string{"https://updates.example.net/flintwall", "http://192.0.2.10/fw", "https://[2001:db8::10]:8443/fw", "https://updates.example.net"} {
		if err := normalizes(t, "source", []any{ok}); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"ftp://updates.example.net/x", "https://user:pw@updates.example.net/x", "https://user@updates.example.net/x",
		"https://updates.example.net/x?token=1", "https://updates.example.net/x#frag", "updates.example.net", "https:///x", ""} {
		if err := normalizes(t, "source", []any{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := normalizes(t, "source", []any{"https://a.example.net/x", "https://a.example.net/x"}); err == nil {
		t.Error("a source listed twice")
	}
	nine := make([]any, 9)
	for i := range nine {
		nine[i] = "https://m" + string(rune('a'+i)) + ".example.net/x"
	}
	if err := normalizes(t, "source", nine); err == nil {
		t.Error("nine sources")
	}
	if err := normalizes(t, "source", nine[:8]); err != nil {
		t.Errorf("eight sources: %v", err)
	}
}

func TestUpdateProxyAndVersions(t *testing.T) {
	for _, ok := range []string{"http://proxy.example.net:3128", "http://user@proxy.example.net:3128", "http://[2001:db8::3]:3128/"} {
		if err := normalizes(t, "proxy", ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://user:pw@proxy.example.net:3128", "socks5://proxy.example.net", "proxy.example.net:3128", "http://proxy.example.net/path"} {
		if err := normalizes(t, "proxy", bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for _, f := range []string{"skip", "hold-below"} {
		for _, ok := range []string{"1.2.3", "10.20.30-rc.1", "none"} {
			if err := normalizes(t, f, ok); err != nil {
				t.Errorf("%s %s: %v", f, ok, err)
			}
		}
		for _, bad := range []string{"1.2", "v1.2.3", "latest", "1.2.3; rm", "-1.2.3"} {
			if err := normalizes(t, f, bad); err == nil {
				t.Errorf("%s %q was accepted", f, bad)
			}
		}
	}
	for _, ok := range []string{"8M", "100k", "unlimited", "1000"} {
		if err := normalizes(t, "download-rate", ok); err != nil {
			t.Errorf("download-rate %s: %v", ok, err)
		}
	}
	for _, bad := range []string{"999", "fast", "0"} {
		if err := normalizes(t, "download-rate", bad); err == nil {
			t.Errorf("download-rate %q was accepted", bad)
		}
	}
}

// A setting listed in system.UpdateUnbuilt is refused at any value, and one that is not listed is not. The
// list is empty now, so a setting is put on it here to prove the refusal works for the next one.
func TestUpdateUnbuiltIsRefused(t *testing.T) {
	code := func(f map[string]any) bool { return has(lint(t, upd(f)), "E-UPDATE-UNBUILT") }
	f := map[string]any{"download-rate": "8M"}
	if code(f) {
		t.Fatal("download-rate was refused while on no list")
	}
	system.UpdateUnbuilt["download-rate"] = "a later step"
	t.Cleanup(func() { delete(system.UpdateUnbuilt, "download-rate") })
	if !code(f) {
		t.Error("a setting on the unbuilt list was accepted")
	}
	if code(map[string]any{}) {
		t.Error("a box that sets nothing on the list was refused")
	}
}

func TestUpdateValidation(t *testing.T) {
	code := func(f map[string]any, c string) bool { return has(lint(t, upd(f)), c) }
	// E-UPDATE-HEALTH: grace over timeout. Near-miss: equal.
	if !code(map[string]any{"health-grace": "10m", "health-timeout": "5m"}, "E-UPDATE-HEALTH") {
		t.Error("E-UPDATE-HEALTH: grace over timeout")
	}
	if code(map[string]any{"health-grace": "5m", "health-timeout": "5m"}, "E-UPDATE-HEALTH") {
		t.Error("E-UPDATE-HEALTH: grace equal to timeout")
	}
	if code(map[string]any{}, "E-UPDATE-HEALTH") {
		t.Error("E-UPDATE-HEALTH: the defaults (180s, 300s)")
	}
	// download-via is built: an interface, or a table, is accepted. A table that is no row is refused
	// (E-UPDATE-VIA), with the built-in tables and a bad item as the near-misses.
	for _, ok := range [][]any{{"wan2"}, {"table:main"}, {"table:local", "wan1"}} {
		if code(map[string]any{"download-via": ok}, "E-UPDATE-VIA") || code(map[string]any{"download-via": ok}, "E-UPDATE-UNBUILT") {
			t.Errorf("download-via %v was refused", ok)
		}
	}
	if !code(map[string]any{"download-via": []any{"table:nonesuch"}}, "E-UPDATE-VIA") {
		t.Error("E-UPDATE-VIA: a table that is no row")
	}
	for _, bad := range []string{"wan 1", "table:", "a/b", "waaaaaaaaaaaaaaaan"} {
		if err := normalizes(t, "download-via", []any{bad}); err == nil {
			t.Errorf("download-via item %q was accepted", bad)
		}
	}
	if code(map[string]any{"download-rate": "8M"}, "E-UPDATE-UNBUILT") {
		t.Error("E-UPDATE-UNBUILT: download-rate, which is inert and harmless until the download exists")
	}
	// W-UPDATE-HTTP: plain http. Near-miss: https.
	if !code(map[string]any{"source": []any{"http://192.0.2.10/fw"}}, "W-UPDATE-HTTP") {
		t.Error("W-UPDATE-HTTP: http source")
	}
	if code(map[string]any{"source": []any{"https://updates.example.net/fw"}}, "W-UPDATE-HTTP") {
		t.Error("W-UPDATE-HTTP: https source")
	}
	// N-UPDATE-OFF: a source set while the channel is off.
	if !code(map[string]any{"channel": "none", "source": []any{"https://updates.example.net/fw"}}, "N-UPDATE-OFF") {
		t.Error("N-UPDATE-OFF")
	}
	if code(map[string]any{"channel": "testing", "source": []any{"https://updates.example.net/fw"}}, "N-UPDATE-OFF") {
		t.Error("N-UPDATE-OFF with the channel on")
	}
	// The view objects take no writes.
	reg, _ := all.Registry()
	for _, p := range []string{system.UpdateBEPath, system.UpdateHistoryPath} {
		if o := reg.Object(p); !o.View || len(o.Fields) != 0 {
			t.Errorf("%s is not a read-only view: %+v", p, o)
		}
	}
}

// The box-wide duration settings are range-checked (E-SETTINGS-2) and history-retention is a number of
// commits or a duration, in range (E-SETTINGS-3). Each refusal has its edge beside it.
func TestSettingsRanges(t *testing.T) {
	st := func(f map[string]any) row { return row{system.SettingsPath, schema.SingletonID, f} }
	has2 := func(f map[string]any, code string) bool { return has(lint(t, st(f)), code) }
	for _, c := range []struct {
		f    map[string]any
		code string
		want bool
	}{
		{map[string]any{"safe-mode-grace": "9s"}, "E-SETTINGS-2", true},
		{map[string]any{"safe-mode-grace": "10s"}, "E-SETTINGS-2", false},
		{map[string]any{"safe-mode-grace": "10m"}, "E-SETTINGS-2", false},
		{map[string]any{"safe-mode-grace": "11m"}, "E-SETTINGS-2", true},
		{map[string]any{"candidate-retention": "59m"}, "E-SETTINGS-2", true},
		{map[string]any{"candidate-retention": "1h"}, "E-SETTINGS-2", false},
		{map[string]any{"candidate-retention": "365d"}, "E-SETTINGS-2", false},
		{map[string]any{"candidate-retention": "366d"}, "E-SETTINGS-2", true},
		{map[string]any{"history-retention": "99"}, "E-SETTINGS-3", true},
		{map[string]any{"history-retention": "100"}, "E-SETTINGS-3", false},
		{map[string]any{"history-retention": "1000000"}, "E-SETTINGS-3", false},
		{map[string]any{"history-retention": "1000001"}, "E-SETTINGS-3", true},
		{map[string]any{"history-retention": "23h"}, "E-SETTINGS-3", true},
		{map[string]any{"history-retention": "90d"}, "E-SETTINGS-3", false},
		{map[string]any{"history-retention": "3651d"}, "E-SETTINGS-3", true},
		{map[string]any{}, "E-SETTINGS-2", false},
		{map[string]any{}, "E-SETTINGS-3", false},
	} {
		if got := has2(c.f, c.code); got != c.want {
			t.Errorf("%v: %s is %v, want %v", c.f, c.code, got, c.want)
		}
	}
	for _, bad := range []string{"soon", "-5", "2000commits", "1.5"} {
		if err := normalizesSettings(t, "history-retention", bad); err == nil {
			t.Errorf("history-retention %q was accepted as a type", bad)
		}
	}
	// HistoryRetention names which form it read.
	if n, d, err := system.HistoryRetention("2000"); err != nil || n != 2000 || d != 0 {
		t.Errorf("%d %v %v", n, d, err)
	}
	if n, d, err := system.HistoryRetention("90d"); err != nil || n != 0 || d != 90*24*time.Hour {
		t.Errorf("%d %v %v", n, d, err)
	}
}

func normalizesSettings(t *testing.T, field string, v any) error {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	_, err = reg.Object(system.SettingsPath).Field(field).Type.Normalize(v)
	return err
}
