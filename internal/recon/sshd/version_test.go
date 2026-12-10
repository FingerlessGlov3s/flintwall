package sshd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// fakeSSHD answers -V with a version, and -t by refusing invaliduser where that version would,
// with the words OpenSSH 10.2 uses.
func fakeSSHD(version string) func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case len(args) > 0 && args[0] == "-V":
			return []byte(version + ", OpenSSL 3.5.4 30 Sep 2025\n"), nil
		case len(args) > 0 && args[0] == "-t":
			cfg, _ := os.ReadFile(args[2])
			if strings.Contains(version, "10.2") && strings.Contains(string(cfg), "invaliduser:") {
				return []byte(args[2] + " line 31: PerSourcePenalties: unknown penalty \"invaliduser\"\n" + args[2] + ": terminating, 1 bad configuration options\n"), errors.New("exit status 255")
			}
			return nil, nil
		}
		// ssh-keygen: makes the key file asked for.
		for i, a := range args {
			if a == "-f" && i+1 < len(args) {
				_ = os.WriteFile(args[i+1], []byte("key"), 0o600)
				_ = os.WriteFile(args[i+1]+".pub", []byte("ssh-ed25519 AAAA"), 0o644)
			}
		}
		return nil, nil
	}
}

// Alpine v3.23 has OpenSSH 10.2, which has no invaliduser penalty, and refused the whole config with
// it, so a fresh 1.0.0 install's first config never applied (M10's sixth lab round).
func TestPenaltiesFollowTheSSHDVersion(t *testing.T) {
	for _, c := range []struct {
		version string
		want    bool
	}{{"OpenSSH_10.2p1", false}, {"OpenSSH_10.3p1", true}, {"OpenSSH_11.0p1", true}, {"something else", true}} {
		s := New(Options{ConfigFile: "/x/sshd_config", Dir: t.TempDir(), Helper: "/h", HelperUser: "flintauth", PIDFile: "/run/sshd.pid",
			SSHD: "/usr/sbin/sshd.pam", Exec: fakeSSHD(c.version)})
		st, err := s.Desired(effective(t, nil))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(st.(State).Config, "invaliduser:"); got != c.want {
			t.Errorf("%s: invaliduser written %v, want %v", c.version, got, c.want)
		}
		if !strings.Contains(st.(State).Config, "authfail:5s") {
			t.Errorf("%s: the rest of the penalties went too", c.version)
		}
	}
}

// When sshd refuses a config, its own words are in the error, not only a path.
func TestCheckSaysWhySSHDRefused(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{ConfigFile: filepath.Join(dir, "sshd_config"), Dir: dir, Helper: "/h", HelperUser: "flintauth", PIDFile: "/run/sshd.pid",
		SSHD: "/usr/sbin/sshd.pam", Keygen: "/usr/bin/ssh-keygen", Exec: fakeSSHD("OpenSSH_10.2p1")})
	st, err := s.Desired(effective(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Check(context.Background(), []recon.Op{{Data: st}}); err != nil {
		t.Fatalf("10.2 with the config written for 10.2: %v", err)
	}
	// The same check with the line 10.3 takes is refused, and says so in sshd's words.
	d := st.(State)
	d.Config = strings.Replace(d.Config, "noauth:1s", "noauth:1s invaliduser:5s", 1)
	err = s.Check(context.Background(), []recon.Op{{Data: d}})
	if err == nil || !strings.Contains(err.Error(), `unknown penalty "invaliduser"`) || strings.Contains(err.Error(), ".check-") {
		t.Errorf("%v", err)
	}
}
