package web_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/web"
)

// totpCode is RFC 6238's six-digit code, written apart from internal/totp, as the API's tests do, so the tour
// checks the product against a second implementation. The tour's own (ui/e2e/totp.mjs) is a third.
func totpCode(secret []byte, unix int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	h := mac.Sum(nil)
	o := int(h[19] & 0xf)
	v := (uint32(h[o])&0x7f)<<24 | uint32(h[o+1])<<16 | uint32(h[o+2])<<8 | uint32(h[o+3])
	s := fmt.Sprintf("%010d", v)
	return s[len(s)-6:]
}

// tourBox is the real core and the real web process on loopback, as TestWebProcessAgainstTheCore has them,
// with the real clock (the browser's TOTP codes and the clock check need it), the users the tour logs in as,
// and a second web process whose core does not answer.
// tourBoxName is the name the box shows in the top bar.
var tourBoxName = "fw-tour"

type tourBox struct {
	urls    map[string]string // family to https://<literal>:<port>
	downURL string
	pw      string
	fw      *fwStandIn
	sp      *specialStandIn
	vs      *viewsStandIn
	bobTOTP string
}

func startTourBox(t *testing.T) *tourBox { return startTourBoxFor(t, nil) }

// startTourBoxFor is startTourBox with the rows the tour seeds replaced by seed's, if one is given: the README's
// screenshot (readmeshot_test.go) has a small configuration of its own on the same stand-ins.
func startTourBoxFor(t *testing.T, seed func(b *testbox.Box, root commit.Actor, c string)) *tourBox {
	t.Helper()
	// /tool/ping's stand-in runs a streamed action, as the tour runs one from its window.
	// The firewall's views and the log come from a stand-in with rows of both families (fwtour_test.go).
	objs := append(append([]*schema.Object{noCertRef(system.WebService), noCertRef(system.APIService), &firewall.Alias, &firewall.Entry}, testbox.ToolObjects()...), fwTourObjects()...)
	objs = append(objs, specialTourObjects()...)                 // M8 step 4b's windows (specialtour_b_test.go)
	objs = append(objs, &tourAlarm, &system.Health)              // M8 step 5's alarm and the alarms the top bar counts (viewstour_test.go)
	objs = append(objs, tuiTourObjects()...)                     // M8 step 6's hostile lease history (tuitour_test.go)
	objs = append(objs, uxm3TourObjects()...)                    // the lease address, health check and singletons' status (uxm3tour_test.go)
	objs = append(objs, uxd1TourObjects()...)                    // the disk and processor status (uxd1tour_test.go)
	objs = append(append(objs, d2TourObjects()...), &tourSensor) // the time zone field and the sensors (uxd2_test.go)
	// The resources object, whose presence is what makes the top bar read the box's load and memory (the G3 part answers the read itself).
	objs = append(objs, &system.Resource)
	objs = append(objs, uxh2TourObjects()...) // the object forms of T-UI-29 (uxh2tour_test.go)
	fw := newFWStandIn()
	sp := newSpecialStandIn()
	vs := &viewsStandIn{}
	ss := newSensorStandIn(t)
	b := testbox.NewWith(t, testbox.With{Objects: objs, Drawn: all.Sectioned, Subsystems: []recon.Subsystem{testbox.NewTool(), fw, sp, vs, tuiStandIn{}, uxd1StandIn{}, uxm3StandIn{}, ss},
		// Drawn: the product's own declarations as the product draws them, their common and advanced fields (A-4850).
		// A processor of its own for the processor window, read and pushed by the real producer (uxd1tour_test.go).
		PlatformSys: uxd1Sys(t)}, func(o *commit.Options) { o.Dynamic = uxu5Dynamic })
	b.Options.TrafficHistory = seededHistory()
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	start := time.Now()
	b.Options.Now = time.Now
	b.Options.Elapsed = func() time.Duration { return time.Since(start) }
	// Safe mode's shortest grace, so the tour's session losses revert in seconds (T-SAFE-2, M8 step 4a).
	b.Options.SafeModeGrace = 10 * time.Second
	b.Restart()
	root := testbox.Admin("root")
	tb := &tourBox{pw: "Pw-tour-0123456789ab", urls: map[string]string{}}
	loop := []any{"127.0.0.0/8", "::1/128"}
	c := b.Candidate(root)
	b.Add(root, c, system.GroupPath, testbox.F{"name": "viewer", "path-rules": []any{"/:read"}, "login-channels": []any{"web"}})
	for _, u := range []testbox.F{
		{"name": "alice", "group": "full", "password": tb.pw, "allowed-address": loop},
		{"name": "bob", "group": "full", "password": tb.pw, "allowed-address": loop},
		{"name": "carol", "group": "full", "password": tb.pw, "allowed-address": loop, "must-change-password": true},
		{"name": "dave", "group": "full", "password": tb.pw, "allowed-address": loop, "inactivity-timeout": "1m"},
		// Safe mode's tour: erin holds it, frank is the other admin who sees it held.
		{"name": "erin", "group": "full", "password": tb.pw, "allowed-address": loop},
		{"name": "frank", "group": "full", "password": tb.pw, "allowed-address": loop},
		// The user menu's Change my password: gina's group may read everything and write nothing, and may log in on the web, so she has no right to edit users.
		{"name": "gina", "group": "viewer", "password": tb.pw, "allowed-address": loop},
	} {
		b.Add(root, c, system.UserPath, u)
	}
	if seed != nil {
		seed(b, root, c)
	} else {
		b.Add(root, c, firewall.AliasPath, testbox.F{"name": "office", "type": "host", "entries": []any{"192.0.2.10", "2001:db8::10"}, "comment": "desk machines"})
		b.Add(root, c, firewall.AliasPath, testbox.F{"name": "lab", "type": "network", "entries": []any{"198.51.100.0/24", "2001:db8:100::/48"}})
		// A host alias for Add to alias to stage into: an address goes into a host alias only (M8 step 5, A-4377).
		b.Add(root, c, firewall.AliasPath, testbox.F{"name": "tour-hosts", "type": "host", "entries": []any{"203.0.113.5"}})
		// Links of the fake subsystem, whose kernel answers status, so the tour reads live status from the core.
		b.Add(root, c, "/test/link", testbox.F{"name": "ether1"})
		b.Add(root, c, "/test/link", testbox.F{"name": "ether2", "mtu": 9000})
		// A tunnel whose peer is a full IPv6 address with a port, 47 characters: the long-address column rules.
		b.Add(root, c, "/test/tunnel", testbox.F{"name": "tun0", "parent": "ether1", "peer-endpoint": "[2001:db8:1234:5678:9abc:def0:1234:5678]:51820", "dns": []any{"192.0.2.53", "2001:db8::53"}})
		// Zones in their colours, a pair with a rate limit's count, and the rule the log names.
		zid := map[string]string{}
		for _, z := range []testbox.F{{"name": "TRUST", "color": "green", "interfaces": []any{"ether1"}}, {"name": "INTERNET", "color": "red", "interfaces": []any{"ether2"}}, {"name": "DMZ", "color": "orange", "interfaces": []any{"tun0"}}, {"name": "IOT", "color": "purple", "interfaces": []any{"vlan30"}}, {"name": "GUEST", "interfaces": []any{"vlan40"}}} {
			zid[z["name"].(string)] = b.Add(root, c, firewall.ZonePath, z)
		}
		b.Add(root, c, firewall.PolicyPath, testbox.F{"from": zid["TRUST"], "to": zid["INTERNET"], "default-action": "drop"})
		specialTourRows(b, root, c)
		uxm3TourRows(b, root, c)
		b.Add(root, c, firewall.RulePath, testbox.F{"name": "web-out", "from": zid["DMZ"], "to": zid["INTERNET"], "protocol": []any{"tcp"}, "dst-port": []any{"443"}})
		// Three rules of one pair, of both families, for the rules window's order, drag and keyboard (M8 step 4a).
		b.Add(root, c, firewall.RulePath, testbox.F{"name": "dns-v6", "from": zid["TRUST"], "to": zid["INTERNET"], "protocol": []any{"udp"}, "dst-port": []any{"53"}, "dst-address": []any{"2001:db8::/32"}})
		b.Add(root, c, firewall.RulePath, testbox.F{"name": "web-v4", "from": zid["TRUST"], "to": zid["INTERNET"], "protocol": []any{"tcp"}, "dst-port": []any{"443"}, "dst-address": []any{"192.0.2.0/24"}})
		b.Add(root, c, firewall.RulePath, testbox.F{"name": "ssh-block", "from": zid["TRUST"], "to": zid["INTERNET"], "protocol": []any{"tcp"}, "dst-port": []any{"22"}, "action": "drop"})
	}
	// The log's warning that its audit chain stays on the box is the tour box's, and acknowledged.
	rep := b.Commit(root, c)
	if rep.Status == commit.StatusNeedsAck {
		var codes []string
		for _, p := range rep.Problems {
			codes = append(codes, p.Code)
		}
		rep = b.Commit(root, c, func(r *commit.Request) { r.Acknowledge = codes })
	}
	if rep.Status != commit.StatusApplied {
		t.Fatalf("commit: %s %v", rep.Status, rep.Problems)
	}
	tb.fw = fw
	tb.sp = sp
	vs.mu.Lock()
	vs.engine = b.Engine
	vs.mu.Unlock()
	tb.vs = vs

	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return commit.Actor{}, io.EOF }, nil)
	if err != nil {
		t.Fatal(err)
	}
	sdir, _ := os.MkdirTemp("", "fw")
	t.Cleanup(func() { os.RemoveAll(sdir) })
	sock := filepath.Join(sdir, "w")
	wl, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// The health subsystem reads its fixture as the daemon's does, and asks for a pass when its alarms change.
	go ss.Run(ctx, func(cause string) { b.Engine.Reconcile(ctx, cause) })
	go api.Serve(ctx, wl, sp.terminal(srv.WebHandler(api.WebOptions{UID: 990, PeerUID: func(*http.Request) (int, bool) { return 990, true }})))
	// The engine's timers, as the daemon runs them: safe mode's grace and a commit's confirm time revert here.
	go func() {
		tk := time.NewTicker(200 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				b.Engine.Tick(ctx)
			}
		}
	}()

	run := func(core *web.Core, fams map[string]string) map[string]string {
		return startWebFor(t, ctx, core, fams, tourBoxName)
	}
	tb.urls = run(web.UnixCore(sock), map[string]string{"IPv4": "127.0.0.1:0", "IPv6": "[::1]:0"})
	tb.downURL = run(web.UnixCore(filepath.Join(sdir, "no-core")), map[string]string{"IPv4": "127.0.0.1:0"})["IPv4"]
	if tb.urls["IPv4"] == "" || tb.downURL == "" {
		t.Fatal("no IPv4 listener")
	}
	tb.bobTOTP = enrolTOTP(t, tb.urls["IPv4"], "bob", tb.pw)
	return tb
}

// startWebFor runs a real web process in front of core, on the given loopback addresses by family, and
// returns each family's https://<literal>:<port>.
func startWebFor(t *testing.T, ctx context.Context, core *web.Core, fams map[string]string, box string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	writeCert(t, dir)
	set := web.Settings{WebEnabled: true, Hosts: []string{"fw.example.net", "127.0.0.1", "::1"}, TLSVersion: "1.2", LoginRate: 100, BoxName: box,
		LoginBanner: "Authorised use only.\nActivity is logged. <b>This is not bold.</b>", Port: 8443}
	data, _ := json.Marshal(set)
	os.WriteFile(filepath.Join(dir, web.SettingsFile), data, 0o600)
	socks := map[int]net.Listener{}
	var specs []web.ListenerSpec
	out := map[string]string{}
	fd := 1
	for fam, addr := range fams {
		l, err := net.Listen(map[string]string{"IPv4": "tcp4", "IPv6": "tcp6"}[fam], addr)
		if err != nil {
			continue
		}
		socks[fd] = l
		host, _, _ := net.SplitHostPort(addr)
		specs = append(specs, web.ListenerSpec{FD: fd, Addr: host, Port: 1, Kind: "https"})
		out[fam] = "https://" + l.Addr().String()
		fd++
	}
	if _, err := web.Run(ctx, web.RunConfig{Listeners: specs, Dir: dir, Core: core, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Open: func(s web.ListenerSpec) (net.Listener, error) { return socks[s.FD], nil }, ReportEv: time.Hour}); err != nil {
		t.Fatal(err)
	}
	return out
}

// webLogin logs a user in through the web process, as the interface does, and returns the session cookie and
// its CSRF token.
func webLogin(t *testing.T, base, user, pw string) (cookie, csrf string) {
	t.Helper()
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, path string, body any) (int, map[string]any) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, base+path, rd)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if cookie != "" {
			req.Header.Set("Cookie", web.CookieName+"="+cookie)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == web.CookieName && c.Value != "" {
				cookie = c.Value
			}
		}
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, out := do("POST", "/login", map[string]string{"name": user, "password": pw}); code != 200 {
		t.Fatalf("login %s at %s: %d %v", user, base, code, out)
	}
	_, self := do("GET", "/rest/session", nil)
	csrf, _ = self["csrf"].(string)
	if cookie == "" || csrf == "" {
		t.Fatalf("login %s at %s: no session (%v)", user, base, self)
	}
	return cookie, csrf
}

// enrolTOTP enrols a user's TOTP through the web process, as a browser would, and returns the secret.
func enrolTOTP(t *testing.T, base, user, pw string) string {
	t.Helper()
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var cookie string
	do := func(method, path string, hdr map[string]string, body any) (int, map[string]any) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, base+path, rd)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if cookie != "" {
			req.Header.Set("Cookie", web.CookieName+"="+cookie)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == web.CookieName && c.Value != "" {
				cookie = c.Value
			}
		}
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, out := do("POST", "/login", nil, map[string]string{"name": user, "password": pw}); code != 200 {
		t.Fatalf("login %s: %d %v", user, code, out)
	}
	_, self := do("GET", "/rest/session", nil, nil)
	csrf, _ := self["csrf"].(string)
	h := map[string]string{web.HeaderCSRF: csrf}
	code, out := do("POST", "/rest/system/user/"+user+"/action/enrol-totp", h, map[string]any{"current-password": pw})
	secret, _ := out["secret"].(string)
	if code != 200 || secret == "" {
		t.Fatalf("enrol-totp: %d %v", code, out)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		t.Fatal(err)
	}
	if code, out := do("POST", "/rest/system/user/"+user+"/action/confirm-totp", h, map[string]any{"code": totpCode(key, time.Now().Unix())}); code != 200 {
		t.Fatalf("confirm-totp: %d %v", code, out)
	}
	do("POST", "/logout", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, nil)
	return secret
}

// T-UI-TOUR: the built web interface in headless Edge, against the real web process and the real core, over
// IPv4 and IPv6: every component in use opened under the strict policy with no violation, the login with its
// banner and generic refusal, the second factor, the forced password change, the idle warning, the clock check,
// the menu from the schema and its search, the window manager, the event socket's drop and reconnect, a list
// window and an object window saving to the candidate, commit and discard, logout, and the page shown when the
// core does not answer. The tour is ui/e2e/tour.mjs; this test starts the box for it and fails if it fails.
//
// It needs Node and Edge, so it runs only when FLINTWALL_UI_TOUR=1, and says so when skipped.
func TestUITour(t *testing.T) {
	if os.Getenv("FLINTWALL_UI_TOUR") != "1" {
		t.Skip("the browser tour runs with FLINTWALL_UI_TOUR=1, and needs Node and Edge: see ui/README.md")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("FLINTWALL_UI_TOUR=1 but there is no node on PATH")
	}
	tb := startTourBox(t)
	out := os.Getenv("FLINTWALL_UI_TOUR_OUT")
	if out == "" {
		out = t.TempDir()
	}
	cfg := map[string]any{"urls": tb.urls, "downURL": tb.downURL, "password": tb.pw, "bobTOTP": tb.bobTOTP, "out": out, "box": "fw-tour"}
	cfgFile := filepath.Join(t.TempDir(), "tour.json")
	data, _ := json.Marshal(cfg)
	os.WriteFile(cfgFile, data, 0o600)
	repo, _ := filepath.Abs(filepath.Join("..", ".."))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join(repo, "ui", "e2e", "tour.mjs"), cfgFile)
	cmd.Dir = filepath.Join(repo, "ui")
	got, err := cmd.CombinedOutput()
	t.Logf("tour output:\n%s", got)
	if err != nil {
		t.Fatalf("the browser tour failed: %v", err)
	}
	if !strings.Contains(string(got), "TOUR PASSED") {
		t.Fatal("the tour ended without saying it passed")
	}
	checkSpecialAfterTour(t, tb.sp)
	// What the firewall's stand-in saw the interface ask (M8 step 3), checked here, apart from the page: the IPv4
	// run killed the one connection its search matched, the IPv6 run the one it selected, and nothing else; the
	// country lookups came in batches of at most 500, and never named a private address.
	tb.fw.mu.Lock()
	defer tb.fw.mu.Unlock()
	if fmt.Sprint(tb.fw.killed) != "[[7003] [7004]]" {
		t.Errorf("the kills ended %v, want [[7003] [7004]]", tb.fw.killed)
	}
	// The IPv6 run ticked "Reset TCP connections too" (A-4423), and only it: the IPv4 run's kill is the control.
	if fmt.Sprint(tb.fw.resets) != "[false true]" {
		t.Errorf("the kills asked for a reset %v, want [false true]", tb.fw.resets)
	}
	if len(tb.fw.infos) == 0 {
		t.Error("no country lookup was made")
	}
	// The simulator's form refused the mixed-family packet itself, so it never reached the core; both families'
	// packets did (M8 step 4a).
	sims := strings.Join(tb.fw.sims, "|")
	if strings.Contains(sims, "192.0.2.10 2001:db8::1") {
		t.Errorf("a packet of mixed families reached the simulator: %s", sims)
	}
	if !strings.Contains(sims, "192.0.2.80 203.0.113.9") || !strings.Contains(sims, "2001:db8:5::7 2001:db8::1") {
		t.Errorf("the simulator was not asked about both families: %s", sims)
	}
	for _, batch := range tb.fw.infos {
		if len(batch) > 500 {
			t.Errorf("a lookup of %d addresses", len(batch))
		}
		for _, a := range batch {
			if strings.HasPrefix(a, "10.") {
				t.Errorf("the private address %s was looked up", a)
			}
		}
	}
}
