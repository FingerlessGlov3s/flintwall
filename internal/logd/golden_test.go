package logd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The protocol's golden files, rust/logd/testdata/protocol: what the core's side writes, which
// rust/logd's protocol_goldens test reads and must write back byte for byte (entries, configs and
// their hashes) or read as Go meant (requests). This test holds them to what Go writes today, so a
// change on either side fails one of the two. FLINTWALL_UPDATE_GOLDEN=1 writes them again, for
// review by hand.

var goldenDir = filepath.Join("..", "..", "rust", "logd", "testdata", "protocol")

func goldenEntries() []Entry {
	t0 := time.Date(2026, 11, 12, 12, 0, 0, 500_000_000, time.UTC)
	plus1 := time.FixedZone("", 3600)
	uid := 992
	return []Entry{
		{ID: 1, Time: t0, Source: "core", Topic: "commit", Severity: Notice, Facility: 3, Program: "flintwalld", Message: "committed"},
		{ID: 2, Time: t0.In(plus1), Source: "syslog", Topic: "auth", Severity: Warning, Facility: 4, Program: "sshd", PID: 42, UID: &uid,
			Message: `Failed password for "root" <from> 192.0.2.10 & more`},
		{ID: 3, Time: t0.Add(123456789), Source: "nflog", Topic: "firewall", Severity: Warning, Program: "kernel", Object: "deny-iot",
			Message: "fw", Fields: Fields{{"action", "drop"}, {"rule", "deny-iot"}, {"zone-pair", "iot->lan"}, {"src", "2001:db8::10"}, {"dpt", "443"}}},
		{ID: 4, Time: t0, Source: "core", Topic: "connection", Severity: Info, Facility: 16, Event: "connection-start", Host: "fw2",
			Message: "tab\there line\nbreak \x01 é€😀  ", Fields: Fields{{"id", "7"}, {"empty", ""}, {"q", `say "hi"`}}},
		{ID: 18446744073709551615, Time: t0, Source: "logd", Topic: "logging", Severity: Debug, Facility: -1, PID: -5, Message: ""},
	}
}

func goldenConfigs() []Config {
	full := Defaults()
	full.Revision, full.Hostname, full.SrcAddress, full.Version = 12, "fw1", "eth0", "1.0.0"
	full.Retention = Duration(720 * time.Hour)
	full.Programs = map[string]string{"b-daemon": "dns", "a-daemon": "dhcp"}
	full.RuleActions = map[string]string{"deny-iot": "drop", "allow-web": "accept"}
	full.Actions = append(full.Actions,
		Action{Name: "graylog", Target: "remote", Remote: "2001:db8::514", Protocol: "tls", Format: "gelf", CheckCertificate: true,
			CAPEM: "-----BEGIN CERTIFICATE-----\nnot <checked> here\n-----END CERTIFICATE-----\n", TLSServerName: "logs.example.net",
			Facility: 16, QueueToDisk: true, RateLimit: 100},
		Action{Name: "udp4", Target: "remote", Remote: "192.0.2.50", SrcAddress: "198.51.100.1", Disabled: true})
	full.Rules = append(full.Rules, Rule{ID: "to-graylog", Topics: []string{"firewall", "!connection"}, Severity: Warning, Action: "graylog", Facility: 20})
	full.Normalize()
	empty := Config{Actions: []Action{}, Rules: []Rule{}}
	return []Config{Defaults(), full, {}, empty}
}

func goldenRequests() [][]byte {
	var out [][]byte
	for _, r := range []Request{
		{ID: 1, Op: "hello"},
		{ID: 2, Op: "submit", Entries: goldenEntries(), Durable: true},
		{ID: 3, Op: "act", Action: "disk", Verb: "test"},
		{ID: 4, Op: "read", Filter: &Filter{Actions: []string{"memory"}, After: 9, Since: time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC), Topics: []string{"auth"}, Text: "Failed", Limit: 50}},
		{ID: 5, Op: "set-config", Config: &goldenConfigs()[1]},
	} {
		b, err := marshalRequest(nil, &r)
		if err != nil {
			panic(err)
		}
		out = append(out, b)
	}
	return out
}

func lines(bs ...[]byte) []byte {
	var b bytes.Buffer
	for _, x := range bs {
		b.Write(x)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func TestProtocolGoldens(t *testing.T) {
	var ents, cfgs [][]byte
	for _, e := range goldenEntries() {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		ents = append(ents, b)
	}
	for _, c := range goldenConfigs() {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		row, _ := json.Marshal(map[string]any{"hash": c.Hash(), "json": string(b)})
		cfgs = append(cfgs, row)
	}
	files := map[string][]byte{"entries.jsonl": lines(ents...), "configs.jsonl": lines(cfgs...), "requests.jsonl": lines(goldenRequests()...)}
	for name, want := range files {
		path := filepath.Join(goldenDir, name)
		if os.Getenv("FLINTWALL_UPDATE_GOLDEN") == "1" {
			os.MkdirAll(goldenDir, 0o755)
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v: FLINTWALL_UPDATE_GOLDEN=1 writes it", err)
		}
		if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
			t.Errorf("%s isn't what Go writes now: if the change is meant, FLINTWALL_UPDATE_GOLDEN=1 writes it, and rust/logd's protocol_goldens must agree", name)
		}
	}
	// The control: a request Go reads back as it was meant, so the files hold what they claim.
	var r Request
	if err := json.Unmarshal(goldenRequests()[1], &r); err != nil || len(r.Entries) != 5 || !strings.Contains(r.Entries[1].Message, "<from>") {
		t.Fatalf("%v %+v", err, r)
	}
}
