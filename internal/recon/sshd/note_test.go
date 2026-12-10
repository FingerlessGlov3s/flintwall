package sshd

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// /system/note login-banner is sshd's Banner, a file written beside the config; with none set
// there's no Banner line, which is the control.
func TestLoginBanner(t *testing.T) {
	reg, err := schema.NewRegistry([]*schema.Object{&system.SSHService, &system.Note})
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{ConfigFile: "/x/sshd_config", Dir: "/var/lib/flintwall/ssh", Helper: "/h"})
	for _, banner := range []string{"", "Authorised use only.\nSecond line."} {
		b := schema.EmptyConfig().Edit()
		if banner != "" {
			v, _ := system.Note.Field("login-banner").Type.Normalize(banner)
			b.Put(system.NotePath, schema.NewRow(schema.SingletonID, "").With("login-banner", v))
		}
		st, err := s.Desired(&schema.Effective{Registry: reg, Config: b.Done()})
		if err != nil {
			t.Fatal(err)
		}
		d := st.(State)
		has := strings.Contains(d.Config, "\nBanner /var/lib/flintwall/ssh/banner\n")
		if has != (banner != "") || (banner != "" && string(d.Files[bannerFile]) != banner+"\n") || (banner == "" && d.Files[bannerFile] != nil) {
			t.Errorf("banner %q: Banner line %v, file %q", banner, has, d.Files[bannerFile])
		}
	}
}
