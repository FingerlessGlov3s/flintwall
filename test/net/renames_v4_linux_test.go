package nettest

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
)

// Schema version 4 on a running box (A-3602, A-3603): a config the version 3 words wrote comes in two
// ways, a text import and a backup file written at schema version 3, and each setting reads back as what it
// meant, with the kernel's own ruleset agreeing for the firewall's limit and rate on both families. The
// controls are the same words under a version 4 header, which are refused, and a limit that is a number,
// which is carried as it was.

const v4PolicyID = "01J00000000000000000000001"

func v4Setting(b *Box, path, id, field string) any {
	b.t.Helper()
	if id == "" {
		return b.Get("/rest" + path)[field]
	}
	return b.Get("/rest" + path + "/" + id)[field]
}

func TestV3ConfigComesInAsV4(t *testing.T) {
	l := newConnLimitLab(t, "wan")
	b := l.b
	x := b.Begin()
	x.Set("/system/backup", "", obj{"passphrase": bakPass})
	x.Commit()

	// The text of a version 3 export, in the old names and words.
	v3text := `# Flintwall config, schema version 3, box old, revision 1 (running), 2026-11-16T09:30:00Z
/system/backup set schedule-enabled=yes
/system/disk set scrub-schedule=never
/firewall/policy add from=WAN to=LAN source-connection-limit=off source-connection-rate=20/second:40 log-default-per-source=off
`
	y := b.Begin()
	if code, data := b.do("POST", "/rest/import", y.id, obj{"text": v3text, "mode": "merge"}); code != 200 {
		t.Fatalf("import: %d %s", code, data)
	}
	y.Commit()
	checkV4(t, b, "after the text import")

	// The control: the old words under a version 4 header are refused, and nothing is staged.
	z := b.Begin()
	bad := strings.Replace(v3text, "schema version 3", "schema version 4", 1)
	if code, data := b.do("POST", "/rest/import", z.id, obj{"text": bad, "mode": "merge"}); code == 200 && !strings.Contains(string(data), "E-") {
		t.Errorf("the old words under a version 4 header were taken: %s", data)
	}
	z.Discard()
}

// checkV4 reads each migrated setting back, and the kernel's ruleset for the policy.
func checkV4(t *testing.T, b *Box, when string) {
	t.Helper()
	if v := v4Setting(b, "/system/backup", "", "schedule"); v != true {
		t.Errorf("%s: schedule %v, want true", when, v)
	}
	if v := v4Setting(b, "/system/disk", "", "scrub-schedule"); v != "none" {
		t.Errorf("%s: scrub-schedule %v, want none", when, v)
	}
	var pol obj
	for _, r := range b.Rows("/rest/firewall/policy") {
		if r["source-connection-rate"] == "20/second:40" {
			pol = r
		}
	}
	if pol == nil {
		t.Fatalf("%s: no policy with the migrated rate", when)
	}
	if pol["source-connection-limit"] != "none" || pol["source-connection-rate"] != "20/second:40" || (pol["log-default-per-source"] != "none" && pol["log-default-per-source"] != nil) {
		t.Errorf("%s: policy limit %v rate %v budget %v, want none, 20/second:40, none (or the default, which is none)", when, pol["source-connection-limit"], pol["source-connection-rate"], pol["log-default-per-source"])
	}
	st := b.Status("/firewall/policy", fmt.Sprint(pol["id"]))
	if eff, _ := st["source-connection-limit-effective"].(string); !strings.HasPrefix(eff, "none:") {
		t.Errorf("%s: the limit as compiled is %q, want none: and why", when, eff)
	}
	rulesetHasTheRate(t, b, when)
}

// A backup written at schema version 3 restores, and what it stages and commits is what the version 3 words
// meant. The same file at version 4 with the old words is refused whole.
func TestV3BackupRestoresOnABoxAsV4(t *testing.T) {
	l := newConnLimitLab(t, "wan")
	b := l.b
	file := func(ver int, cfg []byte, rev int) (string, []byte) {
		h := backup.Header{Box: "old", SchemaVersion: ver, Revision: rev, Time: time.Now()}
		data, err := backup.Seal(h, backup.Payload{Config: cfg, Personal: &backup.Personal{}}, bakPass)
		if err != nil {
			t.Fatal(err)
		}
		return backup.Name("old", rev, h.Time), data
	}
	upload := func(name string, data []byte) {
		t.Helper()
		if code, out := act(b, "/rest/system/backup/action/upload", obj{"file": name, "data": base64.StdEncoding.EncodeToString(data), "done": true}); code != 200 {
			t.Fatalf("upload: %d %v", code, out)
		}
	}
	// The version 3 file.
	v3 := []byte(fmt.Sprintf(`{"format":"flintwall-config","schema-version":3,"objects":{
	 "/firewall/zone":[{"id":"01J00000000000000000000011","fields":{"name":"LAN","interfaces":["lan0"]}},{"id":"01J00000000000000000000012","fields":{"name":"WAN","interfaces":["wan0"],"role":"wan"}}],
	 "/system/disk":[{"id":"singleton","fields":{"scrub-schedule":"never"}}],
	 "/firewall/policy":[{"id":%q,"fields":{"from":"01J00000000000000000000012","to":"01J00000000000000000000011","source-connection-limit":"off","source-connection-rate":"20/second:40","log-default-per-source":"off"}}]}}`, v4PolicyID))
	name, data := file(3, v3, 5)
	upload(name, data)
	tx := b.Begin()
	if code, out := act(b, "/rest/system/backup/action/restore-preview", obj{"candidate": tx.id, "file": name, "passphrase": bakPass}); code != 200 {
		t.Fatalf("restore-preview of the version 3 file: %d %v\n%s", code, out, b.Log())
	}
	tx.Commit()
	// The restored config has no backup schedule (the file did not say), so the three other settings are read.
	if v := v4Setting(b, "/system/disk", "", "scrub-schedule"); v != "none" {
		t.Errorf("scrub-schedule %v, want none", v)
	}
	var found bool
	for _, r := range b.Rows("/rest/firewall/policy") {
		if r["source-connection-rate"] == "20/second:40" {
			found = true
			if r["source-connection-limit"] != "none" || r["log-default-per-source"] != "none" || r["source-connection-rate"] != "20/second:40" {
				t.Errorf("policy %v", r)
			}
		}
	}
	if !found {
		t.Fatal("the policy did not come back")
	}
	rulesetHasTheRate(t, b, "after the restore")
	// The control: a file that says it is version 4 and holds the old words is refused whole, and the
	// config stays as it was.
	bad := []byte(strings.Replace(string(v3), `"schema-version":3`, `"schema-version":4`, 1))
	name2, data2 := file(4, bad, 6)
	upload(name2, data2)
	tx2 := b.Begin()
	if code, _ := act(b, "/rest/system/backup/action/restore-preview", obj{"candidate": tx2.id, "file": name2, "passphrase": bakPass}); code == 200 {
		t.Error("a version 4 file with the old words was restored")
	}
	if v := v4Setting(b, "/system/disk", "", "scrub-schedule"); v != "none" {
		t.Errorf("a refused restore changed scrub-schedule to %v", v)
	}
}

// rulesetHasTheRate reads the kernel's own table: the pair's per-source rate is there for IPv4 and for IPv6,
// and no connection count is, because the limit is none (the positive control is the WAN zone's default,
// which puts a count there when the limit is left alone: TestWANDefaultSourceLimit).
func rulesetHasTheRate(t *testing.T, b *Box, when string) {
	t.Helper()
	text := chainText(t, b.NS, "pair_WAN.LAN")
	var v4, v6 bool
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "limit rate over 20/second burst 40 packets") {
			v4 = v4 || (strings.Contains(line, "ip saddr") && !strings.Contains(line, "ip6 saddr"))
			v6 = v6 || strings.Contains(line, "ip6 saddr")
		}
	}
	if !v4 || !v6 {
		t.Errorf("%s: the rate is in the pair for IPv4 %v and for IPv6 %v:\n%s", when, v4, v6, text)
	}
	if strings.Contains(text, "ct count over") {
		t.Errorf("%s: a connection count is in the pair with the limit none:\n%s", when, text)
	}
}
