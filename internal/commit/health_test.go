package commit_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// healthBox is a box with an alerting subsystem and the health objects.
func healthBox(t *testing.T, tune ...func(*commit.Options)) (*testbox.Box, *alerting) {
	t.Helper()
	s := &alerting{}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s},
		Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}}, tune...)
	return b, s
}

func pass(t *testing.T, b *testbox.Box) {
	t.Helper()
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
}

func ack(b *testbox.Box, who commit.Actor, id, comment string) error {
	_, err := b.Engine.RunAction(context.Background(), who, system.HealthPath, "", "acknowledge", map[string]any{"id": id, "comment": comment})
	return err
}

func rowOf(b *testbox.Box, id string) map[string]any {
	rows, err := b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthPath, nil)
	if err != nil {
		b.T.Fatal(err)
	}
	for _, r := range rows {
		if r["id"] == id {
			return r
		}
	}
	return nil
}

// A-1418: an acknowledgement mutes one alarm. It stays listed with who and why, it is out of the
// counts (the control: the same alarm unacknowledged is in them), it survives a new reading and a
// restart, and it ends at a more serious severity and at a clear.
// T-HEALTH-3.
func TestAcknowledgeMutesUntilWorseOrCleared(t *testing.T) {
	b, s := healthBox(t)
	alice := testbox.Admin("alice")
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "63 C", Severity: "warning"})
	pass(t, b)
	if c := b.Engine.AlarmCounts(); c.Warning != 1 || c.Acknowledged != 0 || c.Highest != "warning" {
		t.Fatalf("control: an unacknowledged alarm: %+v", c)
	}
	if err := ack(b, alice, "disk-temperature:S1", "known, the fan is on order"); err != nil {
		t.Fatal(err)
	}
	r := rowOf(b, "disk-temperature:S1")
	if r["acknowledged"] != true || r["acknowledged-by"] != "alice" || r["comment"] != "known, the fan is on order" {
		t.Errorf("the row after acknowledging: %v", r)
	}
	if c := b.Engine.AlarmCounts(); c.Warning != 0 || c.Acknowledged != 1 || c.Highest != "none" {
		t.Errorf("an acknowledged alarm was counted: %+v", c)
	}
	// A new reading and a restart do not unmute it.
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "64 C", Severity: "warning"})
	pass(t, b)
	b.Restart()
	pass(t, b)
	if r := rowOf(b, "disk-temperature:S1"); r == nil || r["acknowledged"] != true || r["cause"] != "64 C" {
		t.Errorf("after a new reading and a restart: %v", r)
	}
	// A worse severity does.
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "80 C", Severity: "error"})
	pass(t, b)
	if r := rowOf(b, "disk-temperature:S1"); r["acknowledged"] != false {
		t.Errorf("a worse severity left it acknowledged: %v", r)
	}
	if c := b.Engine.AlarmCounts(); c.Error != 1 || c.Acknowledged != 0 {
		t.Errorf("counts after the rise: %+v", c)
	}
	// Acknowledged again, then eased: still acknowledged (it is not worse).
	if err := ack(b, alice, "disk-temperature:S1", ""); err != nil {
		t.Fatal(err)
	}
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "62 C", Severity: "warning"})
	pass(t, b)
	if r := rowOf(b, "disk-temperature:S1"); r["acknowledged"] != true {
		t.Errorf("an easing ended the acknowledgement: %v", r)
	}
	// Unacknowledge counts it again.
	if _, err := b.Engine.RunAction(context.Background(), alice, system.HealthPath, "", "unacknowledge", map[string]any{"id": "disk-temperature:S1"}); err != nil {
		t.Fatal(err)
	}
	if c := b.Engine.AlarmCounts(); c.Warning != 1 || c.Acknowledged != 0 {
		t.Errorf("after unacknowledge: %+v", c)
	}
	// Cleared and raised again, it is a new alarm and unacknowledged.
	if err := ack(b, alice, "disk-temperature:S1", ""); err != nil {
		t.Fatal(err)
	}
	s.alert.Store(nil)
	pass(t, b)
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "62 C", Severity: "warning"})
	pass(t, b)
	if r := rowOf(b, "disk-temperature:S1"); r["acknowledged"] != false {
		t.Errorf("an alarm that cleared and came back kept its acknowledgement: %v", r)
	}
}

// E-HEALTH-1: an alarm that isn't raised can't be acknowledged. The near miss is one that is. A
// reader may not acknowledge, and the refusal changes nothing.
func TestAcknowledgeRefusals(t *testing.T) {
	b, s := healthBox(t)
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "63 C", Severity: "warning"})
	pass(t, b)
	err := ack(b, testbox.Admin("alice"), "zz-temp:S2", "")
	if err == nil || !strings.Contains(err.Error(), "E-HEALTH-1") && !strings.Contains(err.Error(), "no alarm zz-temp:S2 is raised") {
		t.Errorf("an alarm that isn't raised: %v", err)
	}
	reader := commit.Actor{User: "rita", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true}}
	if err := ack(b, reader, "disk-temperature:S1", ""); err == nil {
		t.Error("a reader acknowledged an alarm")
	}
	if rowOf(b, "disk-temperature:S1")["acknowledged"] != false {
		t.Error("a refused acknowledgement changed the alarm")
	}
	// The near miss: it is raised, and a user with write may.
	writer := commit.Actor{User: "wanda", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}}
	if err := ack(b, writer, "disk-temperature:S1", ""); err != nil {
		t.Errorf("a writer: %v", err)
	}
	if _, err := b.Engine.ViewRows(context.Background(), commit.Actor{User: "nobody", Via: "api"}, system.HealthPath, nil); err == nil {
		t.Error("a user without read listed the alarms")
	}
}

// logCapture keeps the log lines the engine writes.
type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler       { return c }
func (c *logCapture) WithGroup(string) slog.Handler            { return c }
func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	var buf bytes.Buffer
	buf.WriteString(r.Level.String() + " " + r.Message)
	r.Attrs(func(a slog.Attr) bool { buf.WriteString(" " + a.Key + "=" + a.Value.String()); return true })
	c.mu.Lock()
	c.lines = append(c.lines, buf.String())
	c.mu.Unlock()
	return nil
}
func (c *logCapture) alarmLines() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, l := range c.lines {
		if strings.Contains(l, "topic=alarm") {
			out = append(out, l)
		}
	}
	return out
}

// A-1415: one log line, topic alarm, for each raise, clear and change of severity, at a level that
// follows the severity; none for a new reading. The control is the raise and the clear themselves.
func TestAlarmLogLines(t *testing.T) {
	cap := &logCapture{}
	b, s := healthBox(t, func(o *commit.Options) { o.Log = slog.New(cap) })
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "63 C", Severity: "warning"})
	pass(t, b)
	lines := cap.alarmLines()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "WARN alarm raised") || !strings.Contains(lines[0], "kind=disk-temperature:S1") || !strings.Contains(lines[0], "severity=warning") {
		t.Fatalf("the raise: %v", lines)
	}
	for _, d := range []string{"64 C", "65 C"} {
		s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: d, Severity: "warning"})
		pass(t, b)
	}
	if got := cap.alarmLines(); len(got) != 1 {
		t.Errorf("a new reading wrote a line: %v", got)
	}
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "90 C", Severity: "critical"})
	pass(t, b)
	got := cap.alarmLines()
	if len(got) != 2 || !strings.Contains(got[1], "alarm severity changed") || !strings.Contains(got[1], "severity=critical") || !strings.HasPrefix(got[1], slog.LevelError.String()+"+4") {
		t.Errorf("the severity change: %v", got)
	}
	s.alert.Store(nil)
	pass(t, b)
	if got := cap.alarmLines(); len(got) != 3 || !strings.Contains(got[2], "alarm cleared") {
		t.Errorf("the clear: %v", got)
	}
	// info is notice: a level between info and warning.
	s.alert.Store(&recon.Alert{Kind: "ha-maintenance", Detail: "x", Severity: "info"})
	pass(t, b)
	if got := cap.alarmLines(); !strings.HasPrefix(got[len(got)-1], slog.LevelInfo.String()+"+2") {
		t.Errorf("info's level: %v", got[len(got)-1])
	}
}

// A-1416, A-5240: a kind nobody registered declares no severity and reads as warning, and the log says it is unregistered. A registered kind
// takes its default when the raise does not say, and what the raise says when it does.
func TestUnregisteredKindIsErrorAndLogged(t *testing.T) {
	cap := &logCapture{}
	b, s := healthBox(t, func(o *commit.Options) { o.Log = slog.New(cap) })
	s.alert.Store(&recon.Alert{Kind: "zz-never-registered", Detail: "x"})
	pass(t, b)
	if r := rowOf(b, "zz-never-registered"); r["severity"] != "warning" {
		t.Errorf("unregistered: %v", r)
	}
	logged := false
	for _, l := range cap.alarmLines() {
		logged = logged || strings.Contains(l, "nobody registered")
	}
	if !logged {
		t.Errorf("no line said it was unregistered: %v", cap.alarmLines())
	}
	// Control: a registered kind with no severity in the raise takes the default and logs no complaint.
	s.alert.Store(&recon.Alert{Kind: "ntp-no-source", Detail: "x"})
	pass(t, b)
	if r := rowOf(b, "ntp-no-source"); r["severity"] != "warning" || r["source"] != "ntp" || r["object"] != "/system/ntp/client" {
		t.Errorf("registered: %v", r)
	}
	// Control: a registered Error kind with no severity in the raise reads as error, not as the fallback.
	s.alert.Store(&recon.Alert{Kind: "ntp-not-running", Detail: "x"})
	pass(t, b)
	if r := rowOf(b, "ntp-not-running"); r["severity"] != "error" {
		t.Errorf("registered error: %v", r)
	}
	for _, l := range cap.alarmLines() {
		if strings.Contains(l, "nobody registered") && strings.Contains(l, "ntp-no-source") {
			t.Errorf("a registered kind was called unregistered: %s", l)
		}
	}
}

// The history is read from the audit log: a raise, a new reading (nothing), an acknowledgement, a
// clear. since and kind filter it; newest first.
func TestAlarmHistory(t *testing.T) {
	b, s := healthBox(t)
	alice := testbox.Admin("alice")
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "63 C", Severity: "warning"})
	pass(t, b)
	b.Clock.Advance(time.Hour)
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "64 C", Severity: "warning"})
	pass(t, b)
	if err := ack(b, alice, "disk-temperature:S1", "seen"); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(time.Hour)
	s.alert.Store(&recon.Alert{Kind: "ntp-no-source", Detail: "x", Severity: "info"})
	pass(t, b)
	b.Clock.Advance(time.Hour)
	mark := b.Clock.Now()
	s.alert.Store(nil)
	pass(t, b)
	rows, err := b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthHistoryPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	var seq []string
	for _, r := range rows {
		seq = append(seq, r["event"].(string)+" "+r["kind"].(string))
	}
	want := "cleared ntp-no-source,raised ntp-no-source,cleared disk-temperature:S1,acknowledged disk-temperature:S1,raised disk-temperature:S1"
	if got := strings.Join(seq, ","); got != want {
		t.Errorf("history:\n got %s\nwant %s", got, want)
	}
	if rows[4]["severity"] != "warning" || rows[4]["detail"] != "63 C" || rows[3]["user"] != "alice" || rows[3]["detail"] != "seen" {
		t.Errorf("the rows' fields: %v / %v", rows[4], rows[3])
	}
	only, _ := b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthHistoryPath, map[string]string{"kind": "ntp-no-source"})
	if len(only) != 2 {
		t.Errorf("kind filter: %d rows", len(only))
	}
	late, _ := b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthHistoryPath, map[string]string{"since": mark.UTC().Format(time.RFC3339)})
	if len(late) != 1 || late[0]["event"] != "cleared" {
		t.Errorf("since filter: %d rows, want the one at or after it", len(late))
	}
	if _, err := b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthHistoryPath, map[string]string{"since": "yesterday"}); err == nil {
		t.Error("a since that isn't a time was taken")
	}
}

// The history holds the newest page of rows, not every alarm entry of the log. Control: with
// room, all five show.
func TestAlarmHistoryIsCapped(t *testing.T) {
	b, s := healthBox(t)
	for i := 0; i < 3; i++ {
		s.alert.Store(&recon.Alert{Kind: "ntp-no-source", Detail: "x", Severity: "info"})
		pass(t, b)
		b.Clock.Advance(time.Hour)
		s.alert.Store(nil)
		pass(t, b)
		b.Clock.Advance(time.Hour)
	}
	rows, _ := b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthHistoryPath, nil)
	if len(rows) != 6 {
		t.Fatalf("with room, every row shows: %d", len(rows))
	}
	defer commit.SetHealthHistoryMaxForTest(4)()
	rows, _ = b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthHistoryPath, nil)
	if len(rows) != 4 || rows[0]["event"] != "cleared" {
		t.Fatalf("the newest four, newest first: %d rows %v", len(rows), rows)
	}
	if rows[3]["event"] != "raised" {
		t.Errorf("the fourth newest is a raise: %v", rows[3])
	}
}

// The counts and the settings status: by severity, highest, and the sorted list worst first.
func TestHealthCountsAndOrder(t *testing.T) {
	b, s := healthBox(t)
	_ = s
	commit.RaiseAlarmForTest(b.Engine, "managed", "an error") // registered error
	commit.RaiseAlarmForTest(b.Engine, "failsafe", "critical")
	commit.RaiseAlarmForTest(b.Engine, "ntp-no-source", "warning")
	commit.RaiseAlarmForTest(b.Engine, "ha-maintenance", "info")
	c := b.Engine.AlarmCounts()
	if c.Critical != 1 || c.Error != 1 || c.Warning != 1 || c.Info != 1 || c.Highest != "critical" {
		t.Errorf("counts: %+v", c)
	}
	rows, _ := b.Engine.ViewRows(context.Background(), testbox.Admin("reader"), system.HealthPath, nil)
	var ids []string
	for _, r := range rows {
		ids = append(ids, r["id"].(string))
	}
	if got := strings.Join(ids, ","); got != "failsafe,managed,ntp-no-source,ha-maintenance" {
		t.Errorf("order: %s", got)
	}
	if err := ack(b, testbox.Admin("alice"), "failsafe", ""); err != nil {
		t.Fatal(err)
	}
	if c := b.Engine.AlarmCounts(); c.Critical != 0 || c.Highest != "error" || c.Acknowledged != 1 {
		t.Errorf("counts with the critical one acknowledged: %+v", c)
	}
	st, err := b.Engine.RowStatus(context.Background(), testbox.Admin("reader"), system.HealthSettingsPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if st["count-error"] != 1 || st["acknowledged"] != 1 || st["highest"] != "error" {
		t.Errorf("status: %v", st)
	}
	if c := (testbox.New(t)).Engine.AlarmCounts(); c.Highest != "none" {
		t.Errorf("no alarms: %+v", c)
	}
}

// A-1506: /system/health/settings shows the other box's summary on a pair, and says so when there is no pair.
func TestHealthSettingsShowsThePeer(t *testing.T) {
	b, _ := healthBox(t)
	read := func() any {
		st, err := b.Engine.RowStatus(context.Background(), testbox.Admin("reader"), system.HealthSettingsPath, "")
		if err != nil {
			t.Fatal(err)
		}
		return st["peer"]
	}
	if got := read(); got != "not a pair" {
		t.Errorf("no pair: %v", got)
	}
	b.Engine.SetPeerHealth(func() string { return "error (0 critical, 1 error, 0 warning, 0 info)" })
	if got := read(); got != "error (0 critical, 1 error, 0 warning, 0 info)" {
		t.Errorf("a pair: %v", got)
	}
}

// A-1504: the notifier is told of each raise, severity change and clear, with the registry's source,
// and of nothing when only the detail moves (the control: three new readings, no event).
func TestOnAlarmHearsRaiseChangeAndClear(t *testing.T) {
	b, s := healthBox(t)
	var mu sync.Mutex
	var got []commit.AlarmEvent
	b.Engine.OnAlarm(func(e commit.AlarmEvent) { mu.Lock(); got = append(got, e); mu.Unlock() })
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "63 C", Severity: "warning"})
	pass(t, b)
	if count() != 1 || got[0].Event != "alarm.raised" || !got[0].Raised || got[0].Source != "disk" || got[0].Severity != "warning" || got[0].Kind != "disk-temperature:S1" {
		t.Fatalf("%+v", got)
	}
	for _, d := range []string{"64 C", "65 C", "66 C"} {
		s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: d, Severity: "warning"})
		pass(t, b)
	}
	if count() != 1 {
		t.Fatalf("a new reading was an event: %d", count())
	}
	s.alert.Store(&recon.Alert{Kind: "disk-temperature:S1", Detail: "80 C", Severity: "error"})
	pass(t, b)
	if count() != 2 || got[1].Event != "alarm.severity" || !got[1].Raised || got[1].Severity != "error" {
		t.Fatalf("%+v", got)
	}
	s.alert.Store(nil)
	pass(t, b)
	if count() != 3 || got[2].Event != "alarm.cleared" || got[2].Raised {
		t.Fatalf("%+v", got)
	}
}
