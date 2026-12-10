package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/sign"
)

var tIssued = time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)

func checkBox(t *testing.T, k sign.SecretKey, floor string) *box.Updater {
	d := t.TempDir()
	p := box.Paths{State: filepath.Join(d, "state"), ImageKeys: filepath.Join(d, "keys"), ImageChain: filepath.Join(d, "chain"), Manifest: filepath.Join(d, "manifest")}
	os.WriteFile(p.ImageKeys, []byte("key="+k.Public().String()+" roles=image,index channels=testing name=t\n"), 0o644)
	os.WriteFile(p.Manifest, []byte("version=1.0.0\nalpine=v3.24\n"), 0o644)
	if floor != "" {
		os.MkdirAll(p.State, 0o700)
		os.WriteFile(filepath.Join(p.State, "security-floor"), []byte(floor+"\n"), 0o600)
	}
	return &box.Updater{P: p, Arch: "x86_64", Now: func() time.Time { return tIssued.Add(time.Hour) }}
}

func serve(t *testing.T, network, addr string, k sign.SecretKey, version int64, versions ...string) string {
	x := &index.Index{Format: index.Format, Version: version, Issued: tIssued, Expires: tIssued.Add(index.Lifetime)}
	for _, v := range versions {
		x.Releases = append(x.Releases, index.Release{Version: v, Channel: "testing", Arch: "x86_64", Counter: 1, Severity: "bugfix", Alpine: "v3.24",
			Released: tIssued, File: "f-" + v + ".fwi", Size: 10, SHA256: strings.Repeat("b", 64)})
	}
	data, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := index.Sign(data, x, k)
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skip(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			w.Write(data)
		case "/index.json.minisig":
			w.Write([]byte(sig))
		default:
			http.NotFound(w, r)
		}
	}))
	s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s.URL
}

func TestCheckCommand(t *testing.T) {
	for _, c := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(c.network, func(t *testing.T) {
			k, _ := sign.Generate()
			u := checkBox(t, k, "")
			url := serve(t, c.network, c.addr, k, 3, "1.1.0")
			var out bytes.Buffer
			if err := runCheck(context.Background(), u, []string{"-source", url}, &out); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			var r fetch.Result
			if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Available) != 1 || r.Available[0].Version != "1.1.0" || r.Index.Version != 3 {
				t.Fatalf("%v %s", err, out.String())
			}
			if _, err := os.Stat(filepath.Join(u.P.State, "index-state.json")); err != nil {
				t.Error("the index wasn't kept:", err)
			}
			// -hold-below and -skip reach the offers.
			out.Reset()
			if err := runCheck(context.Background(), u, []string{"-source", url, "-skip", "1.1.0"}, &out); err != nil || !strings.Contains(out.String(), `"skipped"`) {
				t.Errorf("skip: %v %s", err, out.String())
			}
			// A source that serves nothing: the result is printed and the error returned.
			out.Reset()
			err := runCheck(context.Background(), u, []string{"-source", "http://127.0.0.1:1", "-timeout", "2s"}, &out)
			if err == nil || !strings.Contains(err.Error(), fetch.ErrFetch) || !strings.Contains(out.String(), fetch.ErrFetch) {
				t.Errorf("down: %v %s", err, out.String())
			}
			// A damaged floor refuses the check (fail closed); control: a good one passes.
			bad := checkBox(t, k, "not-a-version")
			if err := runCheck(context.Background(), bad, []string{"-source", url}, &out); err == nil {
				t.Error("a damaged floor was ignored")
			}
			good := checkBox(t, k, "1.0.0")
			if err := runCheck(context.Background(), good, []string{"-source", url}, &out); err != nil {
				t.Errorf("floor 1.0.0: %v", err)
			}
		})
	}
	// No source is a usage error; so are leftovers.
	k, _ := sign.Generate()
	u := checkBox(t, k, "")
	var out bytes.Buffer
	if err := runCheck(context.Background(), u, nil, &out); err == nil || !strings.Contains(out.String(), "E-UPDATE-INDEX-CONFIG") {
		t.Errorf("no source: %v %s", err, out.String())
	}
	if err := runCheck(context.Background(), u, []string{"extra"}, &out); err == nil {
		t.Error("an argument was taken")
	}
	// The proxy password comes from a file and is trimmed of its newline.
	pw := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(pw, []byte("x\n"), 0o600)
	if err := runCheck(context.Background(), u, []string{"-source", "http://127.0.0.1:1", "-proxy", "http://127.0.0.1:1", "-proxy-password-file", pw, "-timeout", "1s"}, &out); err == nil {
		t.Error("no proxy there, yet no error")
	}
	if err := runCheck(context.Background(), u, []string{"-source", "http://x.invalid/", "-proxy-password-file", pw + "-missing"}, &out); err == nil {
		t.Error("a missing password file was ignored")
	}
}
