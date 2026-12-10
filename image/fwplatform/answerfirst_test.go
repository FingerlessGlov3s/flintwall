package main

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/all"
)

// realEngine is the whole product's schema, with no subsystems: it takes a first config as the core does, with
// every check a commit has.
func realEngine(t *testing.T) *commit.Engine {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}

// firstConfigFor builds the first config the way fw-platform first-config does for an answer: its
// management port, hostname, addresses, installer keys, consoles, boot menu and module settings.
func firstConfigFor(t *testing.T, a Answer, skip bool) []byte {
	t.Helper()
	port := "none"
	if a.MgmtPort != "" {
		port = "eth1"
	}
	user, err := FirstUserFrom(a.MgmtIPv4, a.MgmtIPv6, strings.Join(a.SSHKeys, "\n"), a.PasswordHash)
	if err != nil {
		t.Fatal(err)
	}
	consoles := ConsoleArgs(a.Serial, a.Display, a.Primary)
	menuLine := ZBMCmdline(consoles, a.BootMenuTimeout, "")
	if skip {
		menuLine += " zbm.skip"
	}
	menu := ParseMenu(menuLine)
	row := ConsoleRow(OSCmdline(consoles, 1<<30), &menu, firstSerialPort("/nonexistent"))
	settings, err := SettingsRow(a.ModuleLock, a.PreloadModules)
	if err != nil {
		t.Fatal(err)
	}
	mgmt, err := MgmtRows(port, a.MgmtIPv4, a.MgmtGateway4, a.MgmtIPv6, a.MgmtGateway6)
	if err != nil {
		t.Fatal(err)
	}
	data, err := FirstConfigWith(port, a.Hostname, a.MgmtIPv6, user, row, append([]*firstRow{settings}, mgmt...)...)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// P7C-2: every key of the answer file reaches the first config in the type the schema has now. Each answer
// below sets keys to other than their defaults, IPv4 and IPv6 both, and the first config built from it is
// taken by the real schema through the engine's first-config path. The control: the string the module lock used
// to be written as, in the same config, is refused, so the check can fail.
func TestEveryAnswerKeyMakesAFirstConfigTheSchemaTakes(t *testing.T) {
	answers := map[string][]string{
		"defaults":              nil,
		"module lock off":       {"module-lock=no"},
		"preload all":           {"preload-modules=all"},
		"both module settings":  {"module-lock=no", "preload-modules=all"},
		"hostname":              {"hostname=box-1"},
		"serial odd":            {"serial=ttyS1,9600o7r"},
		"serial even":           {"serial=ttyS0,38400e8"},
		"serial none":           {"serial=none"},
		"display off":           {"display=no"},
		"primary display":       {"primary=display"},
		"menu wait for key":     {"boot-menu-timeout=-1"},
		"menu none":             {"boot-menu-timeout=0"},
		"menu long":             {"boot-menu-timeout=600"},
		"ipv4 dhcp":             {"mgmt-port=name:eth1", "mgmt-ipv4=dhcp"},
		"ipv4 static":           {"mgmt-port=name:eth1", "mgmt-ipv4=192.0.2.10/24", "mgmt-gateway4=192.0.2.1", "dns=192.0.2.53"},
		"ipv6 auto":             {"mgmt-port=name:eth1", "mgmt-ipv6=auto"},
		"ipv6 dhcp":             {"mgmt-port=name:eth1", "mgmt-ipv6=dhcp"},
		"ipv6 static":           {"mgmt-port=name:eth1", "mgmt-ipv6=2001:db8::10/64", "mgmt-gateway6=2001:db8::1", "dns=2001:db8::53"},
		"ipv6 none, ipv4 on":    {"mgmt-port=name:eth1", "mgmt-ipv4=198.51.100.7/24", "mgmt-ipv6=none"},
		"dual static, gateways": {"mgmt-port=name:eth1", "mgmt-ipv4=192.0.2.10/24", "mgmt-gateway4=192.0.2.1", "mgmt-ipv6=2001:db8::10/64", "mgmt-gateway6=2001:db8::1"},
		"ipv6 link-local gw":    {"mgmt-port=name:eth1", "mgmt-ipv6=2001:db8::10/64", "mgmt-gateway6=fe80::1"},
		"dual stack, all set": {"mgmt-port=mac:02:00:00:00:00:01", "mgmt-ipv4=dhcp", "mgmt-ipv6=auto", "module-lock=no", "preload-modules=all",
			"serial=ttyS1,115200n8", "primary=display", "boot-menu-timeout=30", "hostname=lab-fw", "dns=192.0.2.53 2001:db8::53"},
	}
	for name, lines := range answers {
		for _, skip := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "", true: " menu hidden"}[skip], func(t *testing.T) {
				a, err := ParseAnswer(strings.NewReader(answerText(lines...)))
				if err != nil {
					t.Fatal(err)
				}
				cfg := firstConfigFor(t, a, skip)
				if _, err := realEngine(t).FirstConfig(context.Background(), from(string(cfg))); err != nil {
					t.Errorf("the core refused the first config this answer makes: %v\n%s", err, cfg)
				}
			})
		}
	}
	t.Run("control: a string where the schema has a bool", func(t *testing.T) {
		a, _ := ParseAnswer(strings.NewReader(answerText("module-lock=no")))
		cfg := strings.Replace(string(firstConfigFor(t, a, false)), `"module-lock": false`, `"module-lock": "no"`, 1)
		if !strings.Contains(cfg, `"module-lock": "no"`) {
			t.Fatal("the control did not change the config")
		}
		if _, err := realEngine(t).FirstConfig(context.Background(), from(cfg)); err == nil || !strings.Contains(err.Error(), "module-lock") {
			t.Errorf("the control was taken: %v", err)
		}
	})
}

func from(s string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(s), nil } }
