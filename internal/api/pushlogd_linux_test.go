//go:build linux

package api_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/logging"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// logView is the log's view and its follow from the real logging subsystem, on a real logd: the rest of the
// subsystem (logd's config) is not this test's.
type logView struct{ lg *logging.Subsystem }

func (logView) Name() string                                      { return "log-view" }
func (logView) DependsOn() []string                               { return nil }
func (logView) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (logView) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (logView) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (logView) Check(context.Context, []recon.Op) error           { return nil }
func (logView) Apply(context.Context, []recon.Op) error           { return nil }
func (logView) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (v logView) ViewPaths() []string                             { return v.lg.ViewPaths() }
func (v logView) View(ctx context.Context, p string, q map[string]string) ([]map[string]any, error) {
	return v.lg.View(ctx, p, q)
}
func (v logView) CanFollow() bool { return v.lg.CanFollow() }
func (v logView) FollowLog(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error {
	return v.lg.FollowLog(ctx, f, each, lost)
}

// The log's live tail through the real logd (LOGD_BINARY, the built rust/logd), the real logging subsystem's
// follow and view, the core's registry and the API's web handler, over a WebSocket on IPv4 and on IPv6 loopback
// (A-4736): two users of different rights subscribe to the same filter; the core holds ONE follow of logd for both;
// lines logged after it are pushed within a second or two, each with logd's id; a container's line goes to the
// administrator and is withheld (and counted) for the user without backup-secrets, as the REST read does. Lines
// carry IPv4 and IPv6 addresses. Control: the same lines read by REST say the same.
func TestPushLogTailFromLogd(t *testing.T) {
	bin := os.Getenv("LOGD_BINARY")
	if bin == "" {
		t.Skip("lab tier: needs LOGD_BINARY, the built flintwall-logd from rust/logd (test/lab/run-logd-tests.sh builds it)")
	}
	dir, err := os.MkdirTemp("", "push-logd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "logd.sock")
	cmd := exec.Command(bin, "-user=", "-core-uid", strconv.Itoa(os.Getuid()), "-state-dir", filepath.Join(dir, "state"), "-log-dir", filepath.Join(dir, "var"),
		"-socket", sock, "-dev-log", filepath.Join(dir, "log"), "-kmsg=")
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		t.Logf("logd said:\n%s", out.String())
	})
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	lg := logging.New(logging.Options{Client: logd.NewClient(sock), Reads: logd.NewClient(sock)})
	all.Objects() // the views' paging declarations, as the product lists them
	b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService), &system.Log}, Subsystems: []recon.Subsystem{logView{lg}}})
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	b.Restart()
	root := testbox.Admin("root")
	const pw = "Pw-logd-0123456789ab"
	c := b.Candidate(root)
	b.Add(root, c, system.GroupPath, testbox.F{"name": "watch", "path-rules": strList("/:read"), "login-channels": strList("web")})
	b.Add(root, c, system.UserPath, testbox.F{"name": "alice", "group": "full", "password": pw, "allowed-address": strList("127.0.0.0/8", "::1/128")})
	b.Add(root, c, system.UserPath, testbox.F{"name": "carol", "group": "watch", "password": pw, "allowed-address": strList("127.0.0.0/8", "::1/128")})
	b.MustApply(root, c)
	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return commit.Actor{User: "alice", Via: "api", Perms: commit.AllPerms()}, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	web := srv.WebHandler(api.WebOptions{UID: 990, PeerUID: func(*http.Request) (int, bool) { return 990, true }})
	if !b.Engine.EventHub().Push().CanFollow() {
		t.Fatal("the core does not follow the log although the logging subsystem can")
	}
	client := logd.NewClient(sock)
	t.Cleanup(client.Close)
	for _, fam := range []struct{ name, listen, src string }{{"IPv4", "127.0.0.1:0", "127.0.0.1"}, {"IPv6", "[::1]:0", "::1"}} {
		t.Run(fam.name, func(t *testing.T) {
			l, err := net.Listen("tcp", fam.listen)
			if err != nil {
				t.Fatalf("%s loopback: %v", fam.name, err)
			}
			ts := httptest.NewUnstartedServer(web)
			ts.Listener = l
			ts.Start()
			defer ts.Close()
			dial := func(user string) *websocket.Conn {
				t.Helper()
				body, _ := json.Marshal(map[string]any{"name": user, "password": pw, "source": fam.src, "local": fam.src + ":443"})
				req, _ := http.NewRequest("POST", ts.URL+"/web/login", strings.NewReader(string(body)))
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				var m map[string]any
				json.NewDecoder(res.Body).Decode(&m)
				res.Body.Close()
				if res.StatusCode != 200 {
					t.Fatalf("login %s: %d %v", user, res.StatusCode, m)
				}
				cfg, _ := websocket.NewConfig("ws"+strings.TrimPrefix(ts.URL, "http")+"/rest/events", ts.URL)
				cfg.Header.Set(api.HeaderWebToken, m["token"].(string))
				cfg.Header.Set(api.HeaderCSRF, m["csrf"].(string))
				cfg.Header.Set(api.HeaderWebSource, fam.src)
				ws, err := websocket.DialConfig(cfg)
				if err != nil {
					t.Fatal(err)
				}
				hello := recvPush(t, ws, func(m map[string]any) bool { return m["type"] == "hello" })
				if !strings.Contains(mustMarshal(hello["push"]), "log") {
					t.Fatalf("the hello does not offer the log: %v", hello)
				}
				websocket.Message.Send(ws, `{"type":"subscribe","subs":[{"id":"t","kind":"log","path":"/log","query":"topic=firewall,container"}]}`)
				recvPush(t, ws, func(m map[string]any) bool { return m["type"] == "log" && m["live"] == true })
				return ws
			}
			// A new follow sends what logd holds from a second before it began (so nothing is lost while it starts):
			// the lines of the family before are kept out of that second.
			time.Sleep(1500 * time.Millisecond)
			alice, carol := dial("alice"), dial("carol")
			defer alice.Close()
			defer carol.Close()
			if _, follows, subs := b.Engine.EventHub().Push().Stats(); follows != 1 || subs != 2 {
				t.Errorf("%d follows of logd for %d subscriptions of one filter, want 1", follows, subs)
			}
			mark := fam.name + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			start := time.Now()
			es := []logd.Entry{
				{Topic: "firewall", Severity: logd.Warning, Message: "fw " + mark, Fields: logd.Fields{{K: "src", V: "192.0.2.10"}, {K: "dst", V: "198.51.100.20"}}},
				{Topic: "container", Severity: logd.Info, Message: "a container's output " + mark},
				{Topic: "firewall", Severity: logd.Warning, Message: "fw " + mark, Fields: logd.Fields{{K: "src", V: "2001:db8::10"}, {K: "dst", V: "2001:db8::20"}}},
			}
			if err := client.Submit(context.Background(), es, false); err != nil {
				t.Fatal(err)
			}
			collect := func(ws *websocket.Conn, want int) (rows []map[string]any, withheld int) {
				for len(rows)+withheld < want {
					m := recvPush(t, ws, func(m map[string]any) bool { return m["type"] == "log" && (m["rows"] != nil || m["withheld"] != nil) })
					for _, r := range m["rows"].([]any) {
						if row := r.(map[string]any); strings.Contains(mustMarshal(row), mark) {
							rows = append(rows, row)
						}
					}
					if w, ok := m["withheld"].(float64); ok {
						withheld += int(w)
					}
				}
				return
			}
			ra, _ := collect(alice, 3)
			took := time.Since(start)
			rc, wc := collect(carol, 3)
			if len(ra) != 3 || !strings.Contains(mustMarshal(ra), "container's output") || !strings.Contains(mustMarshal(ra), "192.0.2.10") || !strings.Contains(mustMarshal(ra), "2001:db8::10") {
				t.Errorf("alice: want the three lines, both families' and the container's: %s", mustMarshal(ra))
			}
			if len(rc) != 2 || wc != 1 || strings.Contains(mustMarshal(rc), "container's output") {
				t.Errorf("carol: want the two firewall lines and one withheld: %s (withheld %d)", mustMarshal(rc), wc)
			}
			if took > 3*time.Second {
				t.Errorf("the lines took %v to come", took)
			}
			// Control: the REST read of the same filter says the same lines, with the same ids.
			got, err := lg.View(context.Background(), system.LogPath, map[string]string{"topic": "firewall,container", "text": mark})
			if err != nil {
				t.Fatal(err)
			}
			ids := map[string]bool{}
			for _, r := range got {
				ids[r["id"].(string)] = true
			}
			for _, r := range ra {
				if !ids[r["id"].(string)] {
					t.Errorf("a pushed line's id %v is not one the read gives: %v", r["id"], ids)
				}
			}
			if len(got) != 3 {
				t.Errorf("control: the read gives %d of the lines, want 3", len(got))
			}
		})
	}
}
