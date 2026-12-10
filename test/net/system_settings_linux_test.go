//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// T-APPLY-4 for /system, the cases in system_settings_test.go: each setting committed on a real
// daemon, with sshd's config written and the account files and login cache too, and read back
// from them, through sshd -T for sshd, never through the product's own code. sshd isn't started:
// sshd -T reads the config as sshd would at a reload, and no namespace needs a NIC, so this runs
// on a VM with only eth0.
func TestEverySystemSetting(t *testing.T) {
	requireLab(t)
	sshd := "/usr/sbin/sshd.pam"
	if _, err := os.Stat(sshd); err != nil {
		sshd = "/usr/sbin/sshd"
	}
	if _, err := os.Stat(sshd); err != nil {
		t.Fatal("this needs sshd, from openssh-server-pam or openssh-server")
	}
	b := newBox(t, "sys")
	// The box's own addresses, for listen-address: a literal the box hasn't got is left out of
	// sshd's config (A-954), so the cases that read one back need it on an interface. A link
	// outside the config, which the core leaves alone, as sshd's address check reads the kernel.
	b.NS.Run("ip", "link", "add", "sys0", "type", "dummy")
	b.NS.Run("ip", "addr", "add", "192.0.2.1/24", "dev", "sys0")
	b.NS.Run("ip", "addr", "add", "2001:db8::1/64", "dev", "sys0", "nodad")
	b.NS.Run("ip", "link", "set", "sys0", "up")
	base := filepath.Join(b.dir, "base")
	os.MkdirAll(base, 0o755)
	for _, f := range []string{"passwd", "group", "shadow"} {
		data, err := os.ReadFile("/etc/" + f)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(base, f), data, 0o600)
	}
	cli := filepath.Join(b.bin, "flint")
	b.Args = append(b.Args, "--accounts-dir", filepath.Join(b.dir, "accounts"), "--accounts-base", base, "--home-dir", filepath.Join(b.dir, "home"),
		"--cli", cli, "--sshd-config", filepath.Join(b.dir, "sshd_config"), "--sshd-dir", filepath.Join(b.dir, "ssh"), "--sshd", sshd,
		"--auth-helper", cli, "--auth-helper-user", "root", "--sshd-pid-file", filepath.Join(b.dir, "no-sshd.pid"), "--sshd-start=false",
		"--sshd-log", filepath.Join(b.dir, "no-sshd.log"), "--shell", "/bin/bash")
	b.Start()
	x := b.Begin()
	// keeper stays an administrator, so lab can be anything.
	x.Add(userPath, obj{"name": "keeper", "group": "full", "allowed-address": []string{"192.0.2.0/24"}, "password": "Pw-first-two-8"})
	x.Add(userPath, obj{"name": "lab", "group": "full", "allowed-address": []string{"192.0.2.0/24"}, "password": "Pw-first-one-7"})
	keyID := x.Add("/system/user/ssh-key", obj{"user": "lab", "key": skKey})
	rootKeyID := x.Add("/system/user/root-key", obj{"key": rootSKKey, "allowed-from": []string{"203.0.113.0/24"}})
	x.Commit()

	subst := func(s string) string {
		return strings.NewReplacer("{dir}", b.dir, "{cli}", cli).Replace(s)
	}
	sshdT := func(addr string) map[string]string {
		out, err := exec.Command(sshd, "-T", "-f", filepath.Join(b.dir, "sshd_config"),
			"-C", "user=root,host=lab,addr="+addr+",laddr=192.0.2.1,lport=2200").CombinedOutput()
		if err != nil {
			t.Fatalf("sshd -T: %v\n%s", err, out)
		}
		m := map[string]string{}
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(l, " "); ok {
				m[k] = v
			}
		}
		return m
	}
	readJSON := func(name string, v any) {
		data, err := os.ReadFile(filepath.Join(b.dir, "root", "login", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatal(err)
		}
	}
	text := func(v any) string {
		switch x := v.(type) {
		case nil:
			return ""
		case string:
			return x
		case []any:
			var s []string
			for _, i := range x {
				s = append(s, fmt.Sprint(i))
			}
			return strings.Join(s, ",")
		case float64:
			return fmt.Sprintf("%.0f", x)
		}
		return fmt.Sprint(v)
	}
	cacheUser := func() map[string]any {
		var u struct {
			Users []map[string]any `json:"users"`
		}
		readJSON("users.json", &u)
		for _, x := range u.Users {
			if x["name"] == "lab" || x["name"] == "lab2" {
				return x
			}
		}
		return nil
	}
	read := func(how string, plain string) string {
		kind, arg, _ := strings.Cut(how, ":")
		switch kind {
		case "sshd":
			v := sshdT("192.0.2.10")[arg]
			if arg == "permitrootlogin" && v == "without-password" {
				// sshd -T may print prohibit-password by its deprecated alias, which sshd_config(5)
				// says is the same setting.
				v = "prohibit-password"
			}
			return v
		case "sshd-out":
			return sshdT("198.51.100.10")[arg]
		case "listen":
			// sshd's listen address and whether an alarm of the kind named is up.
			state := "none"
			for _, k := range b.alarms() {
				if k == arg {
					state = "raised"
				}
			}
			return sshdT("192.0.2.10")["listenaddress"] + "; " + arg + " " + state
		case "penalty":
			for _, kv := range strings.Fields(sshdT("192.0.2.10")["persourcepenalties"]) {
				if k, v, ok := strings.Cut(kv, ":"); ok && k == arg {
					return v
				}
			}
			return ""
		case "user":
			return text(cacheUser()[arg])
		case "key":
			keys, _ := cacheUser()["keys"].([]any)
			if len(keys) == 0 {
				return ""
			}
			return text(keys[0].(map[string]any)[arg])
		case "root":
			var u struct {
				Root *struct {
					Keys []map[string]any `json:"keys"`
				} `json:"root"`
			}
			readJSON("users.json", &u)
			if u.Root == nil || len(u.Root.Keys) == 0 {
				return ""
			}
			return text(u.Root.Keys[0][arg])
		case "lockout":
			var u struct {
				Lockout map[string]any `json:"lockout"`
			}
			readJSON("users.json", &u)
			return text(u.Lockout[arg])
		case "passwd":
			data, _ := os.ReadFile(filepath.Join(b.dir, "accounts", "passwd"))
			for _, l := range strings.Split(string(data), "\n") {
				if f := strings.Split(l, ":"); len(f) == 7 && strings.HasPrefix(f[0], "lab") {
					return f[0] + " " + f[6]
				}
			}
			return ""
		case "hash":
			data, _ := os.ReadFile(filepath.Join(b.dir, "root", "login", "secrets.json"))
			if strings.Contains(string(data), plain) {
				return "the password itself"
			}
			var s struct {
				Hashes map[string]string `json:"hashes"`
			}
			json.Unmarshal(data, &s)
			if strings.HasPrefix(s.Hashes["lab"], "$argon2id$") {
				return "argon2id"
			}
			return s.Hashes["lab"]
		case "banner":
			data, _ := os.ReadFile(filepath.Join(b.dir, "ssh", "banner"))
			if sshdT("192.0.2.10")["banner"] != filepath.Join(b.dir, "ssh", "banner") {
				return "no Banner in sshd -T"
			}
			return strings.TrimSpace(string(data))
		case "tmout":
			out := b.Action("/rest/system/shell/action/command", obj{"command": "echo $TMOUT"})
			return strings.TrimSpace(fmt.Sprint(out["output"]))
		}
		t.Fatalf("no reader %s", how)
		return ""
	}
	// The key, which can only be set when it's added: the login cache has it, a security key.
	if got := read("key:key", ""); got != strings.Fields(skKey)[0]+" "+strings.Fields(skKey)[1] {
		t.Errorf("the key the cache holds: %q, not %q", got, skKey)
	}
	// Root's key, with root-login=no as it ships: not in the cache, and sshd refuses root. The
	// root-login case turns it on, and what follows reads the key from the cache (A-300).
	if got := read("root:key", ""); got != "" {
		t.Errorf("root-login=no, and the cache has root's key: %q", got)
	}
	if got := read("sshd:permitrootlogin", ""); got != "no" {
		t.Errorf("root-login=no, and sshd -T has permitrootlogin %q", got)
	}
	rootChecked := false
	for _, c := range systemCases {
		selector := ""
		switch c.path {
		case userPath:
			selector = "lab"
		case "/system/user/ssh-key":
			selector = keyID
		case "/system/user/root-key":
			selector = rootKeyID
			if !rootChecked {
				rootChecked = true
				if got := read("root:key", ""); got != strings.Join(strings.Fields(rootSKKey)[:2], " ") {
					t.Errorf("root-login=key: the key the cache's root section holds: %q, not %q", got, rootSKKey)
				}
			}
		}
		x := b.Begin()
		fields := obj{c.field: c.value}
		for k, v := range c.also {
			fields[k] = v
		}
		x.Set(c.path, selector, fields)
		x.Commit()
		plain, _ := c.value.(string)
		if got, want := read(c.read, plain), subst(c.want); got != want {
			t.Errorf("%s %s=%v: %s reads %q, not %q", c.path, c.field, c.value, c.read, got, want)
		}
	}
	t.Logf("T-APPLY-4 for /system: %d settings read back", len(systemCases))
}
