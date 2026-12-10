package box

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 11: test 16 had its own sshd listening on 2323 when the update was armed, which the trial then
// expected back, and failed every trial on. Only management's own ports count.
func TestManagementIsOnlyManagementsPorts(t *testing.T) {
	listening := map[string]bool{"0.0.0.0:22": true, "[::]:22": true, "0.0.0.0:2323": true, "[::]:2323": true, "192.0.2.10:8080": true}
	d := t.TempDir()
	p := Paths{SSHDConfig: filepath.Join(d, "sshd_config")}
	if got := strings.Join(Management(listening, p.ManagementPorts()), " "); got != "0.0.0.0:22 [::]:22" {
		t.Errorf("no config yet, port 22: %s", got)
	}
	_ = os.WriteFile(p.SSHDConfig, []byte("Port 22\nport 2222\nPortX 9\n"), 0o644)
	listening["[2001:db8::10]:2222"] = true
	if got := strings.Join(Management(listening, p.ManagementPorts()), " "); got != "0.0.0.0:22 [2001:db8::10]:2222 [::]:22" {
		t.Errorf("ports 22 and 2222: %s", got)
	}
}

// The web and API services' HTTPS ports are management too, so a release that breaks them fails the
// trial (A-1562). The redirect's port is not, a disabled service's port is not, and an IPv6 socket is
// as good as an IPv4 one.
func TestManagementPortsIncludeWebAndAPI(t *testing.T) {
	d := t.TempDir()
	p := Paths{SSHDConfig: filepath.Join(d, "sshd_config"), WebSettings: filepath.Join(d, "settings.json")}
	listening := map[string]bool{"0.0.0.0:22": true, "0.0.0.0:443": true, "[::]:443": true, "0.0.0.0:80": true, "0.0.0.0:8444": true, "[2001:db8::10]:8444": true}
	if got := strings.Join(Management(listening, p.ManagementPorts()), " "); got != "0.0.0.0:22" {
		t.Errorf("no settings file: %s", got)
	}
	_ = os.WriteFile(p.WebSettings, []byte(`{"web-enabled":true,"api-enabled":false,"port":443,"api-port":8444,"http-redirect":true,"http-port":80}`), 0o644)
	if got := strings.Join(Management(listening, p.ManagementPorts()), " "); got != "0.0.0.0:22 0.0.0.0:443 [::]:443" {
		t.Errorf("web on 443, api off, redirect on 80: %s", got)
	}
	_ = os.WriteFile(p.WebSettings, []byte(`{"web-enabled":false,"api-enabled":true,"port":443,"api-port":8444}`), 0o644)
	if got := strings.Join(Management(listening, p.ManagementPorts()), " "); got != "0.0.0.0:22 0.0.0.0:8444 [2001:db8::10]:8444" {
		t.Errorf("web off, api on 8444: %s", got)
	}
	_ = os.WriteFile(p.WebSettings, []byte("not json"), 0o644)
	if got := strings.Join(Management(listening, p.ManagementPorts()), " "); got != "0.0.0.0:22" {
		t.Errorf("bad settings file: %s", got)
	}
}
