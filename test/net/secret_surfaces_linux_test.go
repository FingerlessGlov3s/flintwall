//go:build linux

package nettest

import (
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// T-SECRET-7, the every-surface secret search on a real box (T-SECRET-1 over the running daemon): a distinctive
// value is planted in a user's password, a named secret, an API token and an SNMP user, then every way
// the box tells anyone anything is searched for it: each object's REST read and status, the plain
// export, the history, the audit log, the log, the daemon's own output, and every file in the box's
// directory. A search that can't find anything fails: the controls are the values where they are meant
// to be (the token in the reply that made it, the named secret in an export asked to show secrets).
// The product has no support bundle yet, so there is none to search.

func TestNoSecretValueOnAnySurface(t *testing.T) {
	requireLab(t)
	b := newBox(t, "secsearch")
	b.Start()
	const (
		userPW   = "PLANT-user-pw-93c1d7e0"
		named    = "PLANT-named-secret-5a2e88b4"
		snmpAuth = "PLANT-snmp-auth-71f0c3aa"
		snmpEnc  = "PLANT-snmp-enc-0d94be12"
	)
	x := b.Begin()
	x.Add("/system/user", obj{"name": "carol", "group": "full", "password": userPW, "allowed-address": []string{"192.0.2.0/24", "2001:db8::/32"}})
	x.Add("/system/secret", obj{"name": "dbpw", "value": named, "usable-by": []string{"/system/trigger"}})
	x.Add("/system/snmp/user", obj{"name": "su", "authentication-password": snmpAuth, "encryption-password": snmpEnc, "allowed-from": []string{"192.0.2.0/24"}})
	tok := addToken(x, obj{"name": "searched", "user": "carol", "scope": []string{"/:read"}, "allowed-from": []string{"192.0.2.0/24", "2001:db8::/32"}, "expires": "30d"})
	x.Commit()
	_, tokSecret, _ := strings.Cut(strings.TrimPrefix(tok.value, "fwt_"), "_")
	if tokSecret == "" {
		t.Fatalf("the token %q has no secret part", tok.value)
	}
	// A rotate shows another once; the old one is searched for as well.
	rot := b.Action("/rest/system/user/api-token/"+tok.id+"/action/rotate", obj{})
	newTok, _ := rot["token"].(string)
	_, newSecret, _ := strings.Cut(strings.TrimPrefix(newTok, "fwt_"), "_")
	if newSecret == "" {
		t.Fatalf("rotate shows %v", rot)
	}
	secrets := []string{userPW, named, snmpAuth, snmpEnc, tokSecret, newSecret}

	// Every surface, read as root over the local socket.
	var surfaces = map[string]string{}
	read := func(name, path string) {
		code, data := b.do("GET", path, "", nil)
		if code != 200 {
			t.Errorf("%s: GET %s: %d", name, path, code)
			return
		}
		surfaces[name] = string(data)
	}
	for _, p := range []string{"/system/user", "/system/secret", "/system/snmp/user", "/system/user/api-token", "/system/user/group", "/system/logging/audit"} {
		read("read "+p, "/rest"+p)
	}
	read("rows status carol", "/rest/system/user/carol/status")
	read("token status", "/rest/system/user/api-token/searched/status")
	read("secret status", "/rest/system/secret/dbpw/status")
	read("plain export", "/rest/export")
	read("plain export, verbose", "/rest/export?verbose=yes")
	read("history", "/rest/history")
	read("audit", "/rest/audit?limit=10000")
	read("log", "/rest/log?limit=10000")
	surfaces["daemon output"] = b.Log()
	filepath.WalkDir(b.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, err := os.ReadFile(p); err == nil && len(data) < 64<<20 {
				surfaces["file "+strings.TrimPrefix(filepath.ToSlash(p), filepath.ToSlash(b.dir))] = string(data)
			}
		}
		return nil
	})
	if len(surfaces) < 25 {
		t.Fatalf("the search read only %d surfaces: it has stopped reading", len(surfaces))
	}
	for name, text := range surfaces {
		for _, s := range secrets {
			if hasPlanted(text, s) {
				t.Errorf("%s holds the planted value %q", name, s[:10]+"...")
			}
		}
	}
	// Controls: the search can find a value where it is meant to be.
	if !hasPlanted(tok.value, tokSecret) || !hasPlanted(newTok, newSecret) {
		t.Fatal("control: the token's own text doesn't hold its secret")
	}
	code, data := b.do("GET", "/rest/export?show-secrets=yes", "", nil)
	if code != 200 || strings.Count(string(data), named) != 1 {
		t.Errorf("control: an export that shows secrets holds the named secret %d times (HTTP %d), want 1", strings.Count(string(data), named), code)
	}
	if code, data = b.do("GET", "/rest/export?show-secrets=yes", "", nil); strings.Contains(string(data), tokSecret) || strings.Contains(string(data), newSecret) {
		t.Errorf("an export that shows secrets holds a token's secret: only its hash is kept (HTTP %d)", code)
	}
}

// hasPlanted looks for a value in the forms it could be written in.
func hasPlanted(text, v string) bool {
	if strings.Contains(text, v) {
		return true
	}
	for _, f := range secretForms(v) {
		if strings.Contains(text, f) {
			return true
		}
	}
	return false
}

func secretForms(s string) []string {
	return []string{base64.StdEncoding.EncodeToString([]byte(s)), base64.RawStdEncoding.EncodeToString([]byte(s)),
		base64.URLEncoding.EncodeToString([]byte(s)), hex.EncodeToString([]byte(s))}
}
