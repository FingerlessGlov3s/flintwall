package supportbundle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func src(name, data string) Source {
	return Source{Name: name, Fn: func(context.Context) ([]byte, error) { return []byte(data), nil }}
}

func TestBundleHoldsWhatWasAskedAndSaysWhatWasLeftOut(t *testing.T) {
	var buf bytes.Buffer
	man, sum, err := Write(context.Background(), &buf, now, []Source{
		src("config.txt", "/ip/address\n  address=192.0.2.1/24\n  password=@secret:abc123\n"),
		src("status/system-resource.json", `{"uptime":"1d"}`),
		src("commands/ip-addr-4.txt", "1: lo: <LOOPBACK>"),
		src("logs/connection-log.json", "198.51.100.7 -> 203.0.113.9"),
		src("data/ip-database/prefixes.db", "x"),
		src("secrets/master.key", "KEY"),
		src("keys/id_ed25519", "KEY"),
		src("state/totp-seeds.json", "{}"),
		{Name: "commands/zpool-status.txt", Fn: func(context.Context) ([]byte, error) { return nil, errors.New("zpool: not found") }},
	})
	if err != nil || len(sum) != 64 {
		t.Fatal(err, sum)
	}
	files, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MANIFEST", "config.txt", "status/system-resource.json", "commands/ip-addr-4.txt", "commands/zpool-status.txt"} {
		if _, ok := files[want]; !ok {
			t.Errorf("%s is missing: %v", want, keys(files))
		}
	}
	for _, never := range []string{"logs/connection-log.json", "data/ip-database/prefixes.db", "secrets/master.key", "keys/id_ed25519", "state/totp-seeds.json"} {
		if _, ok := files[never]; ok {
			t.Errorf("%s is in the bundle", never)
		}
	}
	if len(man.Skipped) != 5 {
		t.Errorf("skipped: %v", man.Skipped)
	}
	// Nothing is silent: the manifest names what was skipped, and a source that failed has its error as the file.
	m := string(files["MANIFEST"])
	if !strings.Contains(m, "logs/connection-log.json\tskipped") || !strings.Contains(m, "zpool: not found") {
		t.Errorf("manifest:\n%s", m)
	}
	if !strings.Contains(string(files["commands/zpool-status.txt"]), "could not be collected") {
		t.Errorf("the failed source: %q", files["commands/zpool-status.txt"])
	}
	// A secret reference is kept (it is what the config holds); no value is in any file.
	if !strings.Contains(string(files["config.txt"]), "@secret:abc123") {
		t.Error("the reference was removed")
	}
}

func keys(m map[string][]byte) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

func TestScrubTakesLinesThatCarrySecretValues(t *testing.T) {
	in := "user admin\nhash $argon2id$v=19$m=65536,t=3,p=4$abc$def\nkey\n-----BEGIN OPENSSH PRIVATE KEY-----\nuri otpauth://totp/x?secret=ABC\nnormal\n"
	out, n := Scrub([]byte(in))
	if n != 3 || strings.Contains(string(out), "argon2") || strings.Contains(string(out), "PRIVATE KEY") || strings.Contains(string(out), "otpauth") {
		t.Errorf("%d: %s", n, out)
	}
	if !strings.Contains(string(out), "user admin") || !strings.Contains(string(out), "normal") {
		t.Errorf("a clean line was taken: %s", out)
	}
	// Control: text without a secret is returned as it is.
	clean := []byte("nothing here\n")
	if got, n := Scrub(clean); n != 0 || !bytes.Equal(got, clean) {
		t.Errorf("%d %q", n, got)
	}
	// And through the bundle: a source that did read a hash has the line left out and says so.
	var buf bytes.Buffer
	man, _, _ := Write(context.Background(), &buf, now, []Source{src("config.txt", "x\n$argon2id$v=19$m=1$a$b\ny\n")})
	files, _ := Read(&buf)
	if strings.Contains(string(files["config.txt"]), "argon2") || !strings.Contains(man.Entries[0].Error, "1 lines holding secrets") {
		t.Errorf("%s %v", files["config.txt"], man.Entries)
	}
}

func TestExcluded(t *testing.T) {
	for _, n := range []string{"logs/connection-log.json", "connlog/x", "ip-database/y", "state/totp.json", "keys/host.key", "x/private-key", "secrets/a", "state/security-floor", "login-cache/u"} {
		if !Excluded(n) {
			t.Errorf("%s is allowed", n)
		}
	}
	for _, n := range []string{"config.txt", "logs/system.log", "commands/nft-ruleset.txt", "status/system-health.json", "logs/audit.json", "commands/chronyc-tracking.txt", "versions.txt"} {
		if Excluded(n) {
			t.Errorf("%s is excluded", n)
		}
	}
}

func TestNamesCannotLeaveTheBundle(t *testing.T) {
	var buf bytes.Buffer
	if _, _, err := Write(context.Background(), &buf, now, []Source{src("../etc/passwd", "x")}); err == nil {
		t.Error("a name outside the bundle")
	}
	if _, _, err := Write(context.Background(), &buf, now, []Source{src("/etc/passwd", "x")}); err == nil {
		t.Error("an absolute name")
	}
}

func TestCommandsAndLogs(t *testing.T) {
	var ran []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		switch name {
		case "smartctl":
			if len(args) == 1 {
				return []byte("/dev/sda -d sat # /dev/sda, ATA device\n"), nil
			}
			return []byte("SMART report\n"), nil
		case "nft":
			return nil, errors.New("exit status 1")
		}
		return []byte(name + " output\n"), nil
	}
	srcs := append(Commands(run, "/run/chronyd/chronyd.sock"), Smart(run))
	var buf bytes.Buffer
	man, _, err := Write(context.Background(), &buf, now, srcs)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := Read(&buf)
	// The time client's files are asked of its control socket. Control: nothing else is given one.
	for _, want := range []string{"chronyc -h /run/chronyd/chronyd.sock tracking", "chronyc -h /run/chronyd/chronyd.sock sources -v"} {
		if !slices.Contains(ran, want) {
			t.Errorf("not run: %q in %q", want, ran)
		}
	}
	if slices.Contains(ran, "nft -h /run/chronyd/chronyd.sock list ruleset") {
		t.Error("the socket went to another program")
	}
	// Both families are there: a bundle that had only the IPv4 half would be missing the other.
	for _, f := range []string{"commands/ip-addr-4.txt", "commands/ip-addr-6.txt", "commands/ip-route-4.txt", "commands/ip-route-6.txt", "commands/ip-rule-4.txt", "commands/ip-rule-6.txt", "commands/smartctl-scan.txt"} {
		if _, ok := files[f]; !ok {
			t.Errorf("%s is missing", f)
		}
	}
	if !strings.Contains(string(files["commands/smartctl-scan.txt"]), "SMART report") || !strings.Contains(string(files["commands/ip-addr-6.txt"]), "$ ip -6 addr show") {
		t.Errorf("%s", files["commands/smartctl-scan.txt"])
	}
	// A failing program is an entry with its error, and the others are still there.
	var nft *Entry
	for i := range man.Entries {
		if man.Entries[i].Name == "commands/nft-ruleset.txt" {
			nft = &man.Entries[i]
		}
	}
	if nft == nil || !strings.Contains(nft.Error, "exit status 1") {
		t.Errorf("%+v", nft)
	}
}

func TestLogFilesSkipOldAndExcluded(t *testing.T) {
	dir := t.TempDir()
	w := func(name, data string, age time.Duration) {
		p := dir + "/" + name
		os.WriteFile(p, []byte(data), 0o644)
		os.Chtimes(p, now.Add(-age), now.Add(-age))
	}
	w("system.log", "line1\nline2\nline3\n", time.Hour)
	w("old.log", "stale", 10*24*time.Hour)
	w("connection-log.json", "198.51.100.7", time.Hour)
	srcs := LogFiles(dir, now.Add(-7*24*time.Hour), 12)
	var buf bytes.Buffer
	man, _, err := Write(context.Background(), &buf, now, srcs)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := Read(&buf)
	if string(files["logs/system.log"]) != "line2\nline3\n" {
		t.Errorf("not cut to the last 12 bytes: %q", files["logs/system.log"])
	}
	if _, ok := files["logs/old.log"]; ok {
		t.Error("a log older than seven days")
	}
	if _, ok := files["logs/connection-log.json"]; ok || len(man.Skipped) != 1 {
		t.Errorf("the connection log: %v", man.Skipped)
	}
}
