package sshd

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

func effective(t *testing.T, fields map[string]any) *schema.Effective {
	t.Helper()
	reg, err := schema.NewRegistry([]*schema.Object{&system.SSHService, &system.User, &system.SSHKey, &system.UserSettings})
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	r := schema.NewRow(schema.SingletonID, "")
	o := reg.Object(system.SSHServicePath)
	for k, v := range fields {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		r = r.With(k, val)
	}
	b.Put(system.SSHServicePath, r)
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

func render(t *testing.T, fields map[string]any) (string, State) {
	t.Helper()
	s := New(Options{ConfigFile: "/x/sshd_config", Dir: "/var/lib/flintwall/ssh", Helper: "/usr/libexec/flintwall/flint-auth",
		HelperUser: "flintauth", PIDFile: "/run/sshd.pid", HasAddr: func(netip.Addr) bool { return true }})
	st, err := s.Desired(effective(t, fields))
	if err != nil {
		t.Fatal(err)
	}
	return st.(State).Config, st.(State)
}

func has(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+text, "\n"+l+"\n") {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
}

// The defaults, and the fixed values, as system.md lists them: not what this code happens to write.
func TestDefaults(t *testing.T) {
	text, _ := render(t, nil)
	has(t, text, "Port 22", "AddressFamily any", "ClientAliveInterval 5", "ClientAliveCountMax 3", "MaxAuthTries 3",
		"LoginGraceTime 30", "PerSourceNetBlockSize 32:64", "RequiredRSASize 2048", "ChannelTimeout session=600s",
		"UnusedConnectionTimeout 600s", "PasswordAuthentication yes", "PubkeyAuthentication yes", "UsePAM yes",
		"AuthorizedKeysFile none", "AuthorizedKeysCommand /usr/libexec/flintwall/flint-auth keys %u %C",
		"AuthorizedKeysCommandUser flintauth", "MACs -hmac-sha1,hmac-sha1-etm@openssh.com",
		"HostKey /var/lib/flintwall/ssh/ssh_host_ed25519_key", "HostKey /var/lib/flintwall/ssh/ssh_host_rsa_key",
		"PermitRootLogin no", "DisableForwarding yes", "X11Forwarding no", "AllowTcpForwarding no", "AllowAgentForwarding no",
		"AllowStreamLocalForwarding no", "PermitTunnel no", "PermitUserRC no", "PermitUserEnvironment no",
		"PermitEmptyPasswords no", "HostbasedAuthentication no", "PrintMotd no", "ExposeAuthInfo yes",
		"UseDNS no", "LogLevel INFO")
	for _, absent := range []string{"Match", "TrustedUserCAKeys", "RevokedKeys", "HostCertificate", "ListenAddress", "KexAlgorithms"} {
		if strings.Contains(text, absent) {
			t.Errorf("%s with nothing set", absent)
		}
	}
}

func TestSettings(t *testing.T) {
	text, st := render(t, map[string]any{
		"port": []any{22, 2222}, "listen-address": []any{"192.0.2.1", "2001:DB8::1"}, "address-family": "inet6",
		"allowed-from":       []any{"192.0.2.0/24", "::ffff:198.51.100.0/120", "2001:db8::/32"},
		"password-auth-from": []any{"192.0.2.0/25"}, "trusted-user-ca": []any{system.SampleKey + " ca"},
		"revoked-keys": []any{system.SampleKey}, "kex-algorithms": []any{"mlkem768x25519-sha256"}, "macs": []any{"hmac-sha2-256-etm@openssh.com"},
		"idle-timeout": "0s", "host-key-types": []any{"ed25519"},
	})
	has(t, text, "Port 22", "Port 2222", "ListenAddress 192.0.2.1", "ListenAddress [2001:db8::1]", "AddressFamily inet6",
		"PasswordAuthentication no", "TrustedUserCAKeys /var/lib/flintwall/ssh/trusted-user-ca.pub",
		"AuthorizedPrincipalsCommand /usr/libexec/flintwall/flint-auth principals %u %C",
		"RevokedKeys /var/lib/flintwall/ssh/revoked-keys", "KexAlgorithms mlkem768x25519-sha256", "MACs hmac-sha2-256-etm@openssh.com",
		// Everything outside allowed-from is refused, the mapped prefix as IPv4.
		"Match Address *,!192.0.2.0/24,!198.51.100.0/24,!2001:db8::/32", "\tDenyUsers *",
		"Match Address 192.0.2.0/25", "\tPasswordAuthentication yes")
	if strings.Contains(text, "ChannelTimeout") || strings.Contains(text, "ssh_host_rsa_key") {
		t.Errorf("idle-timeout=0 or a host key type not asked for:\n%s", text)
	}
	// Match blocks come after everything they don't belong to.
	if strings.Index(text, "Match") < strings.Index(text, "UseDNS") {
		t.Error("a Match block isn't last")
	}
	if string(st.Files[caFile]) != system.SampleKey+"\n" || string(st.Files[revokedFile]) != system.SampleKey+"\n" {
		t.Errorf("files: %q", st.Files)
	}
}

// Check runs sshd -t on the whole config in a directory of its own, and refuses what it
// refuses; Apply writes the files and reloads; a second plan is empty.
func TestCheckApplyReload(t *testing.T) {
	dir := t.TempDir()
	var calls []string
	var refuse bool
	signals := []string{}
	started := 0
	pidFile := filepath.Join(dir, "sshd.pid")
	s := New(Options{ConfigFile: filepath.Join(dir, "etc", "sshd_config"), Dir: filepath.Join(dir, "ssh"), SSHD: "sshd", Keygen: "ssh-keygen",
		Helper: "flint-auth", PIDFile: pidFile,
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if name == "ssh-keygen" && args[0] == "-q" {
				path := args[len(args)-1]
				os.WriteFile(path, []byte("private"), 0o600)
				os.WriteFile(path+".pub", []byte(system.SampleKey+"\n"), 0o644)
			}
			if name == "sshd" && refuse {
				return []byte("bad config line 3"), os.ErrInvalid
			}
			return nil, nil
		},
		Signal: func(pid int, sig string) error { signals = append(signals, sig); return nil },
		// No sshd runs until the apply starts it, from the config just written (A-953).
		Start: func(context.Context) error {
			started++
			return os.WriteFile(pidFile, []byte("777\n"), 0o644)
		},
		Alive: func(pid int) bool { return pid == 777 },
	})
	e := effective(t, map[string]any{"port": []any{2222}})
	d, _ := s.Desired(e)
	a, _ := s.Actual(context.Background())
	ops := s.Plan(d, a)
	if len(ops) != 1 {
		t.Fatalf("%v", ops)
	}
	refuse = true
	if err := s.Check(context.Background(), ops); err == nil || !strings.Contains(err.Error(), "bad config line 3") {
		t.Fatalf("sshd -t's refusal: %v", err)
	}
	if _, err := os.Stat(s.o.ConfigFile); err == nil {
		t.Fatal("a refused config was written where sshd reads it")
	}
	refuse = false
	if err := s.Check(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(s.o.ConfigFile)
	if !strings.Contains(string(got), "Port 2222\n") {
		t.Fatalf("%s", got)
	}
	if len(signals) != 0 || started != 1 {
		t.Errorf("no sshd running: signals %v, started %d times", signals, started)
	}
	a, _ = s.Actual(context.Background())
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Errorf("a second plan: %v", ops)
	}
	if drift := s.Verify(context.Background(), d); len(drift) != 0 {
		t.Errorf("verify: %v", drift)
	}
	var _ recon.Subsystem = s
	found := false
	for _, c := range calls {
		if strings.HasPrefix(c, "sshd -t -f ") && !strings.HasPrefix(c, "sshd -t -f "+s.o.ConfigFile) {
			found = true
		}
	}
	if !found {
		t.Errorf("sshd -t didn't check a copy: %v", calls)
	}
}

// root-login (A-300): prohibit-password only while it's key, with root's keys from the same
// helper as everyone's, as AuthorizedKeysFile none is fixed. The default, the control, is no.
func TestRootLogin(t *testing.T) {
	off, _ := render(t, nil)
	on, _ := render(t, map[string]any{"root-login": "key"})
	has(t, off, "PermitRootLogin no")
	has(t, on, "PermitRootLogin prohibit-password", "AuthorizedKeysFile none", "AuthorizedKeysCommand /usr/libexec/flintwall/flint-auth keys %u %C")
	if strings.Contains(on, "PermitRootLogin no") || strings.Count(on, "PermitRootLogin") != 1 {
		t.Errorf("root-login=key:\n%s", on)
	}
	if strings.Contains(off, "prohibit-password") {
		t.Errorf("root-login=no:\n%s", off)
	}
	back, _ := render(t, map[string]any{"root-login": "no"})
	if back != off {
		t.Error("root-login=no set explicitly isn't the default's config")
	}
}

// Check runs on a dry run too, so it makes no host key where sshd reads them: the key a
// candidate names is made in the check's own directory, and the config sshd -t reads points there.
// Apply makes the real one (the control). An empty host-key-types is refused by Check, not an
// index panic when the revoked-keys list is a KRL.
func TestCheckMakesNoHostKeys(t *testing.T) {
	dir := t.TempDir()
	var sshdSaw string
	s := New(Options{ConfigFile: filepath.Join(dir, "etc", "sshd_config"), Dir: filepath.Join(dir, "ssh"), SSHD: "sshd", Keygen: "ssh-keygen",
		Helper: "flint-auth",
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "ssh-keygen" && args[0] == "-q" {
				path := args[len(args)-1]
				os.WriteFile(path, []byte("private"), 0o600)
				os.WriteFile(path+".pub", []byte(system.SampleKey+"\n"), 0o644)
			}
			if name == "sshd" {
				b, _ := os.ReadFile(args[len(args)-1])
				sshdSaw = string(b)
			}
			return nil, nil
		},
		Signal: func(int, string) error { return nil }, Alive: func(int) bool { return false },
	})
	d, err := s.Desired(effective(t, map[string]any{"host-key-types": []any{"ecdsa"}}))
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Plan(d, nil)
	if err := s.Check(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.o.Dir, keyFile("ecdsa"))); err == nil {
		t.Fatal("Check made a host key where sshd reads it")
	}
	if !strings.Contains(sshdSaw, "HostKey ") || strings.Contains(sshdSaw, "HostKey "+filepath.ToSlash(s.o.Dir)+"/"+keyFile("ecdsa")) {
		t.Fatalf("sshd -t was given %q", sshdSaw)
	}
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.o.Dir, keyFile("ecdsa"))); err != nil {
		t.Fatalf("control: Apply made no host key: %v", err)
	}

	empty := d.(State)
	empty.Model.HostKeyTypes = nil
	empty.Files = map[string][]byte{revokedFile: []byte("SSHKRL\n\x00krl")}
	if err := s.Check(context.Background(), []recon.Op{{Data: empty}}); err == nil || !strings.Contains(err.Error(), "host-key-types") {
		t.Fatalf("no host key type: %v", err)
	}
}
