package snmpd

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// T-SNMP-4: the community and the v3 passwords of an alarm trap are not on snmptrap's command line,
// where a local user could read them in /proc, and are in a client config in a private directory
// that is gone when the trap has been sent. The control: everything else (the version, user, levels
// and algorithms, the target and the variables) is still on the command line, and the secrets do
// reach snmptrap, through the config. IPv4 and IPv6 targets.
func TestAlarmTrapSecretsAreNotInArgv(t *testing.T) {
	const comm, authPW, privPW = "community-Secret-1", "auth-Secret-22", "priv-Secret-333"
	var argvs [][]string
	var confs, envs []string
	var dirs []string
	s := New(Options{Dir: t.TempDir(), ExecEnv: func(_ context.Context, env []string, _ string, args ...string) ([]byte, error) {
		argvs = append(argvs, args)
		for _, e := range env {
			if d, ok := strings.CutPrefix(e, "SNMPCONFPATH="); ok {
				b, _ := os.ReadFile(filepath.Join(d, "snmp.conf"))
				confs = append(confs, string(b))
				dirs = append(dirs, d)
				if fi, err := os.Stat(d); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
					t.Errorf("the config directory %s is not private: %v %v", d, fi, err)
				}
				envs = append(envs, e)
			}
		}
		return nil, nil
	}})
	s.targets = []TrapTarget{
		{Host: "udp:192.0.2.10:162", Args: []string{"-v", "2c", "-c", comm}},
		{Host: "udp6:[2001:db8::10]:162", V3: true, Args: []string{"-v", "3", "-u", "ops", "-l", "authPriv", "-a", "SHA", "-A", authPW, "-x", "AES", "-X", privPW}},
	}
	s.engine = "80001f8880aabbccdd"
	if err := s.SendAlarm(context.Background(), AlarmEvent{Kind: "link-down", Severity: "major", Detail: "wan1 lost carrier", Raised: true}); err != nil {
		t.Fatal(err)
	}
	if len(argvs) != 2 || len(confs) != 2 {
		t.Fatalf("%d traps sent, %d configs", len(argvs), len(confs))
	}
	for i, argv := range argvs {
		line := strings.Join(argv, " ")
		for _, sec := range []string{comm, authPW, privPW} {
			if strings.Contains(line, sec) {
				t.Errorf("trap %d has a secret on its command line: %s", i, line)
			}
		}
		for _, f := range []string{"-c", "-A", "-X"} {
			for _, a := range argv {
				if a == f {
					t.Errorf("trap %d still has %s: %s", i, f, line)
				}
			}
		}
		if _, err := os.Stat(dirs[i]); err == nil {
			t.Errorf("trap %d left its config directory %s", i, dirs[i])
		}
	}
	if !strings.Contains(confs[0], "defCommunity \""+comm+"\"") {
		t.Errorf("the v2c config: %q", confs[0])
	}
	for _, want := range []string{"defAuthPassphrase \"" + authPW + "\"", "defPrivPassphrase \"" + privPW + "\""} {
		if !strings.Contains(confs[1], want) {
			t.Errorf("the v3 config lacks %s: %q", want, confs[1])
		}
	}
	// The control: what is not secret is still where it was.
	l2 := strings.Join(argvs[1], " ")
	for _, want := range []string{"-v 3", "-u ops", "-l authPriv", "-a SHA", "-x AES", "-e 0x80001f8880aabbccdd", "udp6:[2001:db8::10]:162"} {
		if !strings.Contains(l2, want) {
			t.Errorf("the v3 trap lost %q: %s", want, l2)
		}
	}
	if l1 := strings.Join(argvs[0], " "); !strings.Contains(l1, "-v 2c") || !strings.Contains(l1, "udp:192.0.2.10:162") {
		t.Errorf("the v2c trap: %s", l1)
	}
}
