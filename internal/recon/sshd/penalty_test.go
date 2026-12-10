package sshd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
)

// PerSourcePenalties is written whole. With nothing set it's OpenSSH's own defaults, as sshd -T
// printed them on Alpine's 10.3_p1 (crash 90, authfail 5, noauth 1, invaliduser 5, grace-exceeded
// 10, refuseconnection 10, max 600, min 15, 65536 sources each, permissive), so the defaults here
// can't drift from upstream's unseen. Off is "no", and overflow6 follows overflow unless set.
func TestPerSourcePenalties(t *testing.T) {
	text, _ := render(t, nil)
	has(t, text, "PerSourcePenalties crash:90s authfail:5s noauth:1s invaliduser:5s grace-exceeded:10s refuseconnection:10s max:600s min:15s max-sources4:65536 max-sources6:65536 overflow:permissive overflow6:permissive",
		"MaxStartups 10:30:100", "PerSourceMaxStartups none")
	if strings.Contains(text, "PerSourcePenaltyExemptList") {
		t.Errorf("an exempt list with none set:\n%s", text)
	}
	text, _ = render(t, map[string]any{"penalty-authfail": "30s", "penalty-max": "1h", "penalty-overflow": "deny-all",
		"per-source-penalty-exempt": []any{"192.0.2.10", "2001:db8::/48"}, "per-source-max-startups": 3, "max-startups": "5:50:20"})
	has(t, text, "PerSourcePenalties crash:90s authfail:30s noauth:1s invaliduser:5s grace-exceeded:10s refuseconnection:10s max:3600s min:15s max-sources4:65536 max-sources6:65536 overflow:deny-all overflow6:deny-all",
		"PerSourcePenaltyExemptList 192.0.2.10/32,2001:db8::/48", "PerSourceMaxStartups 3", "MaxStartups 5:50:20")
	text, _ = render(t, map[string]any{"per-source-penalties": false})
	has(t, text, "PerSourcePenalties no")
}

// What sshd's log says about penalties, in its own words, measured at M6 with LogLevel VERBOSE:
// the latest penalty for each source first, and the drops counted.
func TestPenaltyLog(t *testing.T) {
	log := strings.Join([]string{
		"Connection from 127.0.0.1 port 59908 on 127.0.0.1 port 2299 rdomain \"\"",
		"srclimit_penalise: ipv4: new 192.0.2.10/32 active penalty of 5.000 seconds for penalty: attempted authentication by invalid user",
		"drop connection #0 from [192.0.2.10]:59924 on [192.0.2.1]:22 penalty: attempted authentication by invalid user",
		"srclimit_penalise: ipv6: new 2001:db8:1::/64 active penalty of 1.000 seconds for penalty: client disconnected before authentication",
		"Nov  6 05:00:01 box sshd[12]: srclimit_penalise: ipv4: new 192.0.2.10/32 active penalty of 10.000 seconds for penalty: exceeded LoginGraceTime",
		"drop connection #0 from [192.0.2.10]:59934 on [192.0.2.1]:22 penalty: attempted authentication by invalid user",
	}, "\n")
	path := filepath.Join(t.TempDir(), "messages")
	os.WriteFile(path, []byte(log), 0o644)
	src, drops := penaltyLog(path)
	want := []string{"192.0.2.10/32: active penalty of 10.000 seconds for penalty: exceeded LoginGraceTime",
		"2001:db8:1::/64: active penalty of 1.000 seconds for penalty: client disconnected before authentication"}
	if !slices.Equal(src, want) || drops != 2 {
		t.Errorf("%q %d", src, drops)
	}
	if s, d := penaltyLog(filepath.Join(t.TempDir(), "none")); s != nil || d != 0 {
		t.Errorf("no log: %v %d", s, d)
	}
}

// The same lines as flintwall-logd's disk action writes them, one JSON object each, read from a file
// logd itself wrote. Another program's line saying the same is no penalty: the control.
func TestPenaltyLogFromLogd(t *testing.T) {
	dir := t.TempDir()
	var es []logd.Entry
	for _, m := range []struct{ prog, line string }{
		{"sshd-session", "srclimit_penalise: ipv6: new 2001:db8:1::/64 active penalty of 1.000 seconds for penalty: client disconnected before authentication"},
		{"sshd", "drop connection #0 from [192.0.2.10]:59934 on [192.0.2.1]:22 penalty: attempted authentication by invalid user"},
		{"logger", "srclimit_penalise: ipv4: new 198.51.100.66/32 active penalty of 9.000 seconds for penalty: forged"},
	} {
		es = append(es, logd.Entry{Topic: "auth", Severity: logd.Info, Program: m.prog, Message: m.line})
	}
	// A disk action's lines are json.Marshal of each entry, which rust/logd writes byte for byte
	// (TestProtocolGoldens holds the two the same).
	var file []byte
	for i := range es {
		es[i].ID, es[i].Time, es[i].Source = uint64(i+1), time.Date(2026, 11, 12, 12, 0, i, 0, time.UTC), "syslog"
		b, _ := json.Marshal(es[i])
		file = append(append(file, b...), 10)
	}
	if err := os.WriteFile(filepath.Join(dir, "log"), file, 0o640); err != nil {
		t.Fatal(err)
	}
	src, drops := penaltyLog(filepath.Join(dir, "log"))
	if !slices.Equal(src, []string{"2001:db8:1::/64: active penalty of 1.000 seconds for penalty: client disconnected before authentication"}) || drops != 1 {
		t.Errorf("%q %d", src, drops)
	}
}
