package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/sign"
)

// The check split in two: the unprivileged fetch, then root's check reading what it fetched. The
// result must equal a check that went to the network itself, on both families, and a changed byte in
// the fetched file must be refused (the signature is checked by root whatever the file says).
func TestFetchIndexThenCheck(t *testing.T) {
	for _, c := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(c.network, func(t *testing.T) {
			k, _ := sign.Generate()
			url := serve(t, c.network, c.addr, k, 3, "1.1.0")
			var fetched bytes.Buffer
			if err := runFetchIndex(context.Background(), []string{"-source", url}, &fetched); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "fetched.json")
			os.WriteFile(file, fetched.Bytes(), 0o600)

			u := checkBox(t, k, "")
			var out bytes.Buffer
			if err := runCheck(context.Background(), u, []string{"-source", url, "-fetched", file}, &out); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			var r fetch.Result
			if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Available) != 1 || r.Available[0].Version != "1.1.0" {
				t.Fatalf("%v %s", err, out.String())
			}

			// A byte changed in the fetched index: refused, nothing offered.
			var fd fetch.Fetched
			json.Unmarshal(fetched.Bytes(), &fd)
			fd.Sources[0].Index[len(fd.Sources[0].Index)/2] ^= 1
			bad, _ := json.Marshal(fd)
			badFile := filepath.Join(t.TempDir(), "bad.json")
			os.WriteFile(badFile, bad, 0o600)
			out.Reset()
			err := runCheck(context.Background(), checkBox(t, k, ""), []string{"-source", url, "-fetched", badFile}, &out)
			if err == nil || strings.Contains(out.String(), `"1.1.0"`) {
				t.Fatalf("a changed index was accepted: %v %s", err, out.String())
			}
			// A source the fetch has no entry for fails; it is not read from the network instead.
			out.Reset()
			err = runCheck(context.Background(), checkBox(t, k, ""), []string{"-source", "http://127.0.0.1:1", "-fetched", file}, &out)
			if err == nil || !strings.Contains(out.String(), "no index was fetched") {
				t.Fatalf("%v %s", err, out.String())
			}
		})
	}
}

func TestFetchIndexReportsAFailedSource(t *testing.T) {
	var out bytes.Buffer
	if err := runFetchIndex(context.Background(), []string{"-source", "http://127.0.0.1:1", "-timeout", "2s"}, &out); err != nil {
		t.Fatal(err)
	}
	var fd fetch.Fetched
	if json.Unmarshal(out.Bytes(), &fd) != nil || len(fd.Sources) != 1 || fd.Sources[0].Error == "" {
		t.Fatalf("%s", out.String())
	}
}

func TestDownloadCommand(t *testing.T) {
	for _, c := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(c.network, func(t *testing.T) {
			body := bytes.Repeat([]byte("flintwall"), 20_000)
			sum := sha256.Sum256(body)
			l, err := net.Listen(c.network, c.addr)
			if err != nil {
				t.Skip(err)
			}
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.ServeContent(w, r, "x", fetchEpoch, bytes.NewReader(body))
			}))
			s.Listener.Close()
			s.Listener = l
			s.Start()
			defer s.Close()
			dir := t.TempDir()
			args := []string{"-dir", dir, "-source", s.URL, "-file", "f-1.1.0.fwi", "-size", strconv.Itoa(len(body)), "-sha256", hex.EncodeToString(sum[:]), "-version", "1.1.0"}
			var out bytes.Buffer
			if err := runDownload(context.Background(), args, &out); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dir, "f-1.1.0.fwi"))
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("%v", err)
			}
			var p fetch.Progress
			b, _ := os.ReadFile(filepath.Join(dir, progressFile))
			if json.Unmarshal(b, &p) != nil || p.Done != p.Total || p.Total != int64(len(body)) || p.Version != "1.1.0" {
				t.Fatalf("progress %s", b)
			}
			// Control for the refusals: one wrong hash digit and the same server's file is refused.
			args[9] = strings.Repeat("0", 64)
			os.Remove(filepath.Join(dir, "f-1.1.0.fwi"))
			if err := runDownload(context.Background(), args, &out); err == nil || !strings.Contains(err.Error(), fetch.ErrDownload) {
				t.Fatalf("a wrong hash was accepted: %v", err)
			}
			if err := runDownload(context.Background(), []string{"-dir", dir}, &out); err == nil {
				t.Fatal("a download with no entry ran")
			}
		})
	}
}

var fetchEpoch = time.Unix(1_800_000_000, 0)

func TestExpectFrom(t *testing.T) {
	if e, err := expectFrom(box.Expect{}); e != nil || err != nil {
		t.Fatalf("a file by hand: %v %v", e, err)
	}
	if e, err := expectFrom(box.Expect{SHA256: "ab", Version: "1.1.0", Channel: "testing"}); err != nil || e == nil || e.Version != "1.1.0" {
		t.Fatalf("an entry: %v %v", e, err)
	}
	for _, bad := range []box.Expect{{Version: "1.1.0"}, {Channel: "testing"}, {Arch: "x86_64"}} {
		if _, err := expectFrom(bad); err == nil {
			t.Errorf("%+v was accepted with no hash", bad)
		}
	}
}
