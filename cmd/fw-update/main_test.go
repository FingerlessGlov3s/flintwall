package main

import (
	"encoding/base64"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/sign"
)

// argvThroughShell runs a command line through sh, as the tests' box() has the box's shell do, and
// returns the argv the program would get, with the program's own name dropped.
func argvThroughShell(t *testing.T, line string) []string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	// The program is replaced by a function that prints its arguments NUL-separated.
	out, err := exec.Command(sh, "-c", "fwupd() { printf '%s\\0' \"$@\"; }\n"+line).Output()
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

func labKey(t *testing.T) (sign.SecretKey, string) {
	k, _ := sign.Generate()
	d := t.TempDir()
	p := filepath.Join(d, "lab.pub")
	if err := os.WriteFile(p, []byte(k.Public().File()), 0o644); err != nil {
		t.Fatal(err)
	}
	return k, p
}

// Tests 15 and 16's trust-key line, exactly: box "/usr/sbin/fw-update trust-key '$(cat
// "$REL/lab.pub")' -channels testing -index -name lab", through a shell, with a .pub as fw-release
// keygen writes it. Rounds 7 and 8 got "public key \"lab\"" from this.
func TestTrustKeyExactLine(t *testing.T) {
	k, pub := labKey(t)
	file, _ := os.ReadFile(pub)
	line := "fwupd trust-key '" + strings.TrimRight(string(file), "\n") + "' -channels testing -index -name lab"
	argv := argvThroughShell(t, line)
	if len(argv) != 7 || argv[0] != "trust-key" || !strings.HasPrefix(argv[1], "untrusted comment:") {
		t.Fatalf("the shell gave %q", argv)
	}
	keys, err := parseTrustKey(argv[1:])
	if err != nil {
		t.Fatal(err)
	}
	got := keys[0]
	if got.Public.ID != k.ID || got.Name != "lab" || strings.Join(got.Roles, ",") != "image,index" || strings.Join(got.Channels, ",") != "testing" {
		t.Errorf("%+v", got)
	}
}

func TestTrustKeyShapes(t *testing.T) {
	k, pub := labKey(t)
	file, _ := os.ReadFile(pub)
	two, bare := strings.TrimRight(string(file), "\n"), k.Public().String()
	for _, c := range []struct {
		args               []string
		name, roles, chan_ string
	}{
		{[]string{two, "-channels", "testing", "-index", "-name", "lab"}, "lab", "image,index", "testing"},
		{[]string{"-channels", "testing", "-index", "-name", "lab", two}, "lab", "image,index", "testing"},
		{[]string{bare}, "", "image", "testing"},
		{[]string{bare, "-channels=testing,stable"}, "", "image", "testing,stable"},
		{[]string{"-index", bare, "-name", "x"}, "x", "image,index", "testing"},
		{[]string{"--", bare}, "", "image", "testing"},
	} {
		keys, err := parseTrustKey(c.args)
		if err != nil {
			t.Errorf("%q: %v", c.args, err)
			continue
		}
		g := keys[0]
		if g.Public.ID != k.ID || g.Name != c.name || strings.Join(g.Roles, ",") != c.roles || strings.Join(g.Channels, ",") != c.chan_ {
			t.Errorf("%q: %+v", c.args, g)
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(bare)
	wrongAlg := base64.StdEncoding.EncodeToString(append([]byte("Xx"), raw[2:]...))
	for _, bad := range [][]string{
		{},                       // no key: a usage error at once, never a wait for input
		{"lab"},                  // garbage
		{wrongAlg},               // another algorithm
		{"untrusted comment: x"}, // a comment alone
		{bare, bare},             // two keys
		{bare, "-name"},          // a flag with no value
		{bare, "-colour", "x"},   // an unknown flag
	} {
		done := make(chan error, 1)
		go func() { _, err := parseTrustKey(bad); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%q was accepted", bad)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%q waited", bad)
		}
	}
}

// Every shape tests 15 and 16 and the README call install and activate with: the file, or the
// boot environment, among flags in any order.
func TestInstallAndActivateShapes(t *testing.T) {
	inst := func() (*flag.FlagSet, *multi) {
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var acks multi
		fs.Var(&acks, "ack", "")
		for _, b := range []string{"below-floor", "check", "prepare", "no-reboot"} {
			fs.Bool(b, false, "")
		}
		fs.String("by", "", "")
		fs.String("how", "file", "")
		settingsFlags(fs)
		return fs, &acks
	}
	f := "/var/lib/flintwall/staging/flintwall-1.1.0-x86_64.fwi"
	for _, c := range []struct {
		line string
		acks int
	}{
		{"fwupd install " + f + " -no-reboot", 0},
		{"fwupd install " + f + " -no-reboot -ack no-watchdog", 1},
		{"fwupd install " + f + " -no-reboot -ack no-watchdog -timeout 90s -grace 60s", 1},
		{"fwupd install " + f + " -no-reboot -below-floor -check", 0},
		{"fwupd install -ack no-watchdog -ack degraded-pool " + f, 2},
	} {
		argv := argvThroughShell(t, c.line)
		fs, acks := inst()
		pos, err := parseInterleaved(fs, argv[1:])
		if err != nil || len(pos) != 1 || pos[0] != f || len(*acks) != c.acks {
			t.Errorf("%s: %q %v, acks %v", c.line, pos, err, *acks)
		}
	}
	fs, _ := inst()
	pos, err := parseInterleaved(fs, argvThroughShell(t, "fwupd install "+f+" -no-reboot -timeout 90s -grace 60s")[1:])
	if err != nil || fs.Lookup("timeout").Value.String() != "1m30s" || fs.Lookup("grace").Value.String() != "1m0s" || len(pos) != 1 {
		t.Errorf("the trial's settings: %v %v", pos, err)
	}
	for _, line := range []string{"fwupd be activate fw-1.0.0", "fwupd be activate fw-1.0.0 -no-trial", "fwupd be activate -force fw-1.0.0", "fwupd be activate fw-1.0.0 -below-floor -no-trial"} {
		argv := argvThroughShell(t, line)
		fs := flag.NewFlagSet("activate", flag.ContinueOnError)
		fs.Bool("no-trial", false, "")
		fs.Bool("force", false, "")
		fs.Bool("below-floor", false, "")
		fs.String("by", "", "")
		settingsFlags(fs)
		pos, err := parseInterleaved(fs, argv[2:])
		if err != nil || len(pos) != 1 || pos[0] != "fw-1.0.0" {
			t.Errorf("%s: %q %v", line, pos, err)
		}
	}
}

// -health-check names /routing/check rows, repeated, and -include-addons is a switch: both reach the
// trial's settings from install, arm and activate, whatever order they come in. Each refusal has the
// good line as its control.
func TestHealthCheckFlags(t *testing.T) {
	f := "/var/lib/flintwall/staging/flintwall-1.1.0-x86_64.fwi"
	parse := func(line string) (*flag.FlagSet, error) {
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Bool("no-reboot", false, "")
		settingsFlags(fs)
		_, err := parseInterleaved(fs, argvThroughShell(t, line)[1:])
		return fs, err
	}
	fs, err := parse("fwupd install " + f + " -health-check isp-gw -no-reboot -health-check 'wan_2.backup' -include-addons")
	if err != nil {
		t.Fatal(err)
	}
	if got := fs.Lookup("health-check").Value.String(); got != "isp-gw,wan_2.backup" {
		t.Errorf("health checks %q", got)
	}
	if fs.Lookup("include-addons").Value.String() != "true" {
		t.Error("-include-addons did not take")
	}
	// Control for the defaults: neither flag means no checks and no addons.
	fs, err = parse("fwupd install " + f + " -no-reboot")
	if err != nil || fs.Lookup("health-check").Value.String() != "" || fs.Lookup("include-addons").Value.String() != "false" {
		t.Errorf("defaults: %v %q", err, fs.Lookup("health-check").Value.String())
	}
	for _, bad := range []string{
		"-health-check ''", "-health-check '-x'", "-health-check 'a b'", "-health-check 'a;b'", "-health-check '../x'",
		"-health-check isp-gw -health-check isp-gw", "-health-check " + strings.Repeat("a", 65),
	} {
		if _, err := parse("fwupd install " + f + " -no-reboot " + bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	// And they are in the settings that checkSettings sees.
	fs = flag.NewFlagSet("arm", flag.ContinueOnError)
	s := settingsFlags(fs)
	if err := fs.Parse([]string{"-health-check", "isp-gw", "-include-addons"}); err != nil || len(s.HealthChecks) != 1 || !s.IncludeAddons {
		t.Errorf("settings: %+v %v", s, err)
	}
}
