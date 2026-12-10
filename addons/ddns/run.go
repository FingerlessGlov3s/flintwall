package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"flintwall.org/flintwall/addons/ddns/engine"
	"flintwall.org/flintwall/addons/ddns/protocol"
	"flintwall.org/flintwall/internal/certs/dnsupdate"
	"flintwall.org/flintwall/sdk/addon"
)

const (
	root           = "/addon/ddns"
	recordPath     = root + "/record"
	addrPath       = "/ip/address"
	addr6Path      = "/ipv6/address"
	poolPath       = "/ipv6/pool"
	aliasPath      = "/firewall/alias-list"
	aliasEntryPath = aliasPath + "/entry"
	// every is how often each record is looked at, besides each address change.
	every = 30 * time.Second
)

func run() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	c, err := addon.New()
	if err != nil {
		log.Fatal(err)
	}
	m := newManager(c, "/data")
	go m.watch(ctx)
	ready := false
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := m.pass(ctx, time.Now()); err != nil {
			c.Log(ctx, "warn", err.Error())
		} else if !ready {
			ready = c.Ready(ctx) == nil
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.poke:
		}
	}
}

// manager runs an engine for each record row, made again when the row changes.
type manager struct {
	c       *addon.Client
	dir     string
	mu      sync.Mutex
	records map[string]*running // by the row's id
	poke    chan struct{}
	// kernel is /ip/address's and /ipv6/address's kernel views, read once per pass.
	kernel []map[string]any
	// publish is whether this box may send updates: it is the active box of its pair, or has no pair. It
	// is false until the box's role has been heard, so a standby never sends in the moments after the
	// addon starts. role is what the box said, for the status.
	publish bool
	role    string
	// heard is whether any role has arrived since the addon started.
	heard bool

	// For tests: an HTTP client for the protocols in place of one bound to the interface, the
	// web source's answer, the DNS port in place of 53, and no binding at all.
	client  *http.Client
	web     func(ctx context.Context, url string, local netip.Addr, ipv6 bool) (netip.Addr, error)
	dnsPort uint16
	noBind  bool
}

type running struct {
	rec record
	e   *engine.Engine
}

func newManager(c *addon.Client, dir string) *manager {
	return &manager{c: c, dir: dir, records: map[string]*running{}, poke: make(chan struct{}, 1), web: protocol.AskAddress}
}

func (m *manager) wake() {
	select {
	case m.poke <- struct{}{}:
	default:
	}
}

// watch holds the event connection: an address change looks at every record again at once, and
// asks web sources again; the core's validate and action calls come on it too.
func (m *manager) watch(ctx context.Context) {
	for ctx.Err() == nil {
		m.c.Watch(ctx, []string{"interface.address", "system.ha.state"}, addon.Handler{
			Update: func(ev string, state map[string]json.RawMessage) {
				m.mu.Lock()
				if ev == addon.HAEvent {
					m.setRole(state)
				}
				for _, r := range m.records {
					r.e.Invalidate()
				}
				m.mu.Unlock()
				m.wake()
			},
			Validate: m.validate,
			Action:   m.action,
		})
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

// setRole takes the box's role from the HA event's state. Becoming the box that publishes makes every
// record send what it should now, whatever it sent before. The caller holds m.mu.
func (m *manager) setRole(state map[string]json.RawMessage) {
	publish, role := addon.MayPublish(state)
	// Only a box that has heard it was not the one that publishes forgets what it sent: the first role
	// heard is not a change, whether the records exist yet or not.
	if publish && !m.publish && m.heard {
		for _, r := range m.records {
			r.e.Takeover()
		}
	}
	m.publish, m.role, m.heard = publish, role, true
}

// validate checks a commit's records as the addon would read them, so a record the addon can't
// use is refused at commit rather than shown as an error after.
func (m *manager) validate(_ context.Context, req addon.ValidateRequest) []addon.ValidateProblem {
	var out []addon.ValidateProblem
	for _, ch := range req.Changes {
		if ch.Path != recordPath || ch.Op == "delete" {
			continue
		}
		if _, err := parseRecord(ch.Row); err != nil {
			out = append(out, addon.ValidateProblem{Path: ch.Path, ID: ch.ID, Message: err.Error()})
		}
	}
	return out
}

func (m *manager) action(_ context.Context, req addon.ActionRequest) (map[string]any, error) {
	if req.Path != recordPath || req.Action != "update-now" {
		return nil, fmt.Errorf("no action %s on %s", req.Action, req.Path)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.publish {
		return nil, fmt.Errorf("this box is not the active box of its pair, so it sends nothing: run update-now on the active box")
	}
	for _, r := range m.records {
		if r.rec.ID == req.Selector || r.rec.Name == req.Selector {
			r.e.UpdateNow()
			m.wake()
			return map[string]any{"queued": true}, nil
		}
	}
	return nil, fmt.Errorf("no running record %q: is it disabled, or its config in error?", req.Selector)
}

func (m *manager) statePath(id string) string { return filepath.Join(m.dir, "record-"+id+".json") }

func (m *manager) pass(ctx context.Context, now time.Time) error {
	rows, err := m.c.Rows(ctx, recordPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", recordPath, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kernel = nil
	seen := map[string]bool{}
	var problems []string
	for _, row := range rows {
		rec, err := parseRecord(row)
		id := str(row, "id")
		if id == "" {
			continue
		}
		seen[id] = true
		if err != nil {
			problems = append(problems, err.Error())
			delete(m.records, id)
			m.c.ReportRow(ctx, recordPath, id, map[string]any{"state": "error", "message": err.Error()})
			continue
		}
		if rec.Disabled {
			delete(m.records, id)
			m.c.ReportRow(ctx, recordPath, id, map[string]any{"state": "disabled", "message": "disabled: nothing is sent, and DNS keeps what it has"})
			continue
		}
		r := m.records[id]
		if r == nil || r.rec.S.Config != rec.S.Config {
			r, err = m.start(ctx, rec)
			if err != nil {
				problems = append(problems, rec.Name+": "+err.Error())
				delete(m.records, id)
				m.c.ReportRow(ctx, recordPath, id, map[string]any{"state": "error", "message": err.Error()})
				continue
			}
			m.records[id] = r
		}
		if !m.publish {
			m.standby(ctx, r)
			continue
		}
		r.e.Step(ctx, now)
	}
	for id := range m.records {
		if !seen[id] {
			delete(m.records, id)
		}
	}
	// A row that's gone takes its saved state with it.
	if ents, err := os.ReadDir(m.dir); err == nil {
		for _, e := range ents {
			id, ok := strings.CutPrefix(strings.TrimSuffix(e.Name(), ".json"), "record-")
			if ok && !seen[id] {
				os.Remove(filepath.Join(m.dir, e.Name()))
			}
		}
	}
	summary := fmt.Sprintf("%d records", len(m.records))
	if len(problems) > 0 {
		summary += "; " + strings.Join(problems, "; ")
	}
	return m.c.Status(ctx, summary, false)
}

// standby reports a record on a box that does not publish. Its engine is kept, so the record is ready
// the moment the box takes over, and sends nothing.
func (m *manager) standby(ctx context.Context, r *running) {
	if m.heard && m.role != "" {
		r.e.MarkStandby()
	}
	st := r.e.State()
	msg := "this box is not the active box of its pair, so it sends nothing; the active box keeps the name up to date"
	if m.role == "" {
		msg = "the box's HA role is not known yet, so nothing is sent until it is"
	}
	m.c.ReportRow(ctx, recordPath, r.rec.ID, map[string]any{"state": "standby", "ipv4": orEmpty(st.Sent4), "ipv6": orEmpty(st.Sent6),
		"last-update": when(st.LastSuccess), "last-result": st.LastResult, "next-try": "", "message": msg,
		"dropped": orEmpty(st.Dropped), "dns-answer": []string{}, "dns-match": "unknown", "notes": orEmpty(r.rec.Notes)})
}

// start makes a record's engine: its secrets read now, once per config, and its saved state.
func (m *manager) start(ctx context.Context, rec record) (*running, error) {
	secret := func(field string) (string, error) {
		v, err := m.c.Secret(ctx, recordPath, rec.ID, field)
		if err != nil {
			return "", fmt.Errorf("reading its %s: %w", field, err)
		}
		return v, nil
	}
	var send engine.Sender
	var check engine.Checker
	auth := protocol.Authoritative{Resolver: net.DefaultResolver, Port: m.dnsPort}
	port := m.dnsPort
	if port == 0 {
		port = 53
	}
	if rec.CheckServer.IsValid() {
		auth.Server = netip.AddrPortFrom(rec.CheckServer, port)
	}
	password := ""
	if rec.PasswordSet {
		var err error
		if password, err = secret("password"); err != nil {
			return nil, err
		}
	}
	switch rec.Protocol {
	case "dyndns2":
		send = protocol.DynDNS2{URL: rec.URL, Username: rec.Username, Password: password, MyIP: rec.MyIP, AllowHTTP: rec.AllowHTTP, Client: m.client}
	case "http":
		send = protocol.Form{URL: rec.URL, Method: strings.ToUpper(rec.Method), Headers: rec.Headers, Body: rec.Body, ContentType: rec.ContentType,
			Username: rec.Username, Password: password, Auth: rec.Auth, SuccessStatus: rec.SuccessStatus, SuccessText: rec.SuccessText,
			FatalStatus: rec.FatalStatus, AllowHTTP: rec.AllowHTTP, Client: m.client}
	case "rfc2136":
		s, err := secret("tsig-secret")
		if err != nil {
			return nil, err
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil || len(key) == 0 {
			return nil, fmt.Errorf("tsig-secret isn't base64")
		}
		srv := dnsupdate.Server{Addr: netip.AddrPortFrom(rec.Server, port), Zone: rec.Zone, KeyName: rec.KeyName, Algorithm: rec.Algorithm,
			Secret: key, TCP: rec.TCP, Timeout: 10 * time.Second}
		send = protocol.RFC2136{Server: srv, TTL: rec.TTL}
		if !auth.Server.IsValid() {
			auth.Server = srv.Addr
		}
	}
	if m.noBind {
		send = unbound{send}
	}
	if rec.S.Verify {
		check = auth
	}
	var st engine.State
	if b, err := os.ReadFile(m.statePath(rec.ID)); err == nil {
		json.Unmarshal(b, &st)
	}
	r := &running{rec: rec}
	r.e = engine.New(rec.S, &recordBox{m: m, rec: rec}, send, check, st)
	r.e.Changed = func(st engine.State) {
		if b, err := json.Marshal(st); err == nil {
			os.WriteFile(m.statePath(rec.ID), b, 0o600)
		}
	}
	return r, nil
}

// unbound sends with no local address, for tests on a machine without the box's addresses.
type unbound struct{ engine.Sender }

func (u unbound) Send(ctx context.Context, up engine.Update) engine.Result {
	up.Local4, up.Local6 = netip.Addr{}, netip.Addr{}
	return u.Sender.Send(ctx, up)
}

// recordBox is engine.Box through the addon API, for one record.
type recordBox struct {
	m       *manager
	rec     record
	stopped bool
}

func flag(r map[string]any, k string) bool { b, _ := r[k].(bool); return b }

func (b *recordBox) Addresses(ctx context.Context, iface string) ([]engine.KernelAddr, error) {
	if b.m.kernel == nil {
		rows, err := kernelAddresses(ctx, b.m.c)
		if err != nil {
			return nil, err
		}
		b.m.kernel = rows
	}
	var out []engine.KernelAddr
	for _, r := range b.m.kernel {
		if str(r, "interface") != iface {
			continue
		}
		p, err := netip.ParsePrefix(str(r, "address"))
		if err != nil {
			a, err2 := netip.ParseAddr(str(r, "address"))
			if err2 != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, engine.KernelAddr{Prefix: p, Interface: iface, Secondary: flag(r, "secondary"), Temporary: flag(r, "temporary"),
			Deprecated: flag(r, "deprecated"), Tentative: flag(r, "tentative"), DadFailed: flag(r, "dad-failed")})
	}
	return out, nil
}

func (b *recordBox) PoolPrefix(ctx context.Context, pool string) (netip.Prefix, error) {
	st, err := b.m.c.ReadStatus(ctx, poolPath, pool)
	if err != nil {
		return netip.Prefix{}, err
	}
	s := str(st, "actual-prefix")
	if s == "" {
		return netip.Prefix{}, nil
	}
	return netip.ParsePrefix(s)
}

func (b *recordBox) Alias(ctx context.Context, name string) ([]netip.Addr, error) {
	row, err := b.m.c.Row(ctx, aliasPath, name)
	if err != nil {
		return nil, err
	}
	if t := str(row, "type"); t != "dynamic-ipv6-host" {
		return nil, fmt.Errorf("alias %s is %s, not dynamic-ipv6-host", name, t)
	}
	st, err := b.m.c.ReadStatus(ctx, aliasPath, name)
	if err != nil {
		return nil, err
	}
	entries, err := b.m.c.Rows(ctx, aliasEntryPath)
	if err != nil {
		return nil, err
	}
	ps, _ := st["current-prefixes"].([]any)
	var out []netip.Addr
	for _, pv := range ps {
		p, err := netip.ParsePrefix(fmt.Sprint(pv))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if str(e, "alias") != name || flag(e, "disabled") {
				continue
			}
			s := str(e, "address")
			if pp, err := netip.ParsePrefix(s); err == nil {
				s = pp.Addr().String()
			}
			if h, err := netip.ParseAddr(s); err == nil && h.Is6() {
				out = append(out, engine.HostIn(p, h))
			}
		}
	}
	return out, nil
}

func (b *recordBox) Web(ctx context.Context, local netip.Addr, ipv6 bool) (netip.Addr, error) {
	if b.m.noBind {
		local = netip.Addr{}
	}
	if !strings.HasPrefix(b.rec.CheckURL, "https://") && !b.rec.AllowHTTP {
		// What the check URL answers is published for the hostname, so a plain HTTP answer is one
		// anyone on the path can choose.
		return netip.Addr{}, errors.New("check-url is plain HTTP, so its answer could be forged: use https, or allow-plain-http")
	}
	return b.m.web(ctx, b.rec.CheckURL, local, ipv6)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (b *recordBox) Report(ctx context.Context, r engine.Report) {
	// A stop is logged as an error once, besides the status, which a trigger can watch to alarm.
	if r.State == "stopped" && !b.stopped {
		b.m.c.Log(ctx, "error", "record "+b.rec.Name+": "+r.Message)
	}
	b.stopped = r.State == "stopped"
	notes := append(append([]string{}, b.rec.Notes...), r.Notes...)
	b.m.c.ReportRow(ctx, recordPath, b.rec.ID, map[string]any{"state": r.State, "ipv4": orEmpty(r.IPv4), "ipv6": orEmpty(r.IPv6),
		"last-update": when(r.LastUpdate), "last-result": r.LastResult, "next-try": when(r.NextTry), "message": r.Message,
		"dropped": orEmpty(r.Dropped), "dns-answer": orEmpty(r.DNS), "dns-match": r.DNSMatch, "notes": orEmpty(notes)})
}

// record is one row as the engine and the protocols need it. Reads give stored fields only, so
// every default is applied here.
type record struct {
	ID, Name    string
	Disabled    bool
	Protocol    string
	S           engine.Settings
	URL         string
	Username    string
	PasswordSet bool
	MyIP        string
	AllowHTTP   bool
	Method      string
	Headers     []string
	Body        string
	ContentType string
	Auth        string
	SuccessStatus,
	FatalStatus []int
	SuccessText string
	Server      netip.Addr
	Zone        string
	KeyName     string
	Algorithm   string
	TSIGSet     bool
	TCP         bool
	TTL         int
	CheckServer netip.Addr
	CheckURL    string
	Notes       []string
}

func str(r map[string]any, k string) string { s, _ := r[k].(string); return s }

func num(r map[string]any, k string, def int) int {
	switch v := r[k].(type) {
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return def
}

func strList(r map[string]any, k string) []string {
	var out []string
	if vs, ok := r[k].([]any); ok {
		for _, v := range vs {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func intList(r map[string]any, k string) []int {
	var out []int
	if vs, ok := r[k].([]any); ok {
		for _, v := range vs {
			out = append(out, num(map[string]any{"v": v}, "v", 0))
		}
	}
	sort.Ints(out)
	return out
}

// secretSet reads a secret field as a row shows it ({"is-set": true}) or a validate call does
// ({"set": true}).
func secretSet(r map[string]any, k string) bool {
	m, ok := r[k].(map[string]any)
	return ok && (m["is-set"] == true || m["set"] == true)
}

func boolOr(r map[string]any, k string, def bool) bool {
	if b, ok := r[k].(bool); ok {
		return b
	}
	return def
}

var durPart = regexp.MustCompile(`([0-9]+)(w|d|h|m|s)`)

// dur reads a duration as the box writes one, such as 5m, 25d or 3m10s.
func dur(r map[string]any, k string, def time.Duration) (time.Duration, error) {
	s := str(r, k)
	if s == "" {
		return def, nil
	}
	parts := durPart.FindAllStringSubmatch(s, -1)
	if strings.Join(durPart.FindAllString(s, -1), "") != s || len(parts) == 0 {
		return 0, fmt.Errorf("%s: %q isn't a duration", k, s)
	}
	unit := map[string]time.Duration{"w": 7 * 24 * time.Hour, "d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second}
	var d time.Duration
	for _, p := range parts {
		n, _ := strconv.Atoi(p[1])
		d += time.Duration(n) * unit[p[2]]
	}
	return d, nil
}

// portsAllowed are the URL ports the manifest lets the addon reach. Tests add their servers'.
var portsAllowed = map[string]bool{"80": true, "443": true}

var labelRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)

func dnsName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// parseRecord reads a row and refuses what the addon can't use, with the reason: the same check
// at commit (validate) and at each pass.
func parseRecord(r map[string]any) (record, error) {
	rec := record{ID: str(r, "id"), Name: str(r, "name"), Disabled: boolOr(r, "disabled", false), Protocol: str(r, "protocol"), S: engine.Defaults()}
	bad := func(format string, a ...any) (record, error) {
		return rec, fmt.Errorf("record %s: "+format, append([]any{rec.Name}, a...)...)
	}
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	rec.S.Config = hex.EncodeToString(sum[:])
	rec.S.CheckKey = str(r, "check-url") + "|" + strconv.FormatBool(boolOr(r, "allow-plain-http", false))
	rec.S.Hostname = strings.TrimSuffix(strings.ToLower(str(r, "hostname")), ".")
	if !dnsName(rec.S.Hostname) {
		return bad("hostname %q isn't a domain name", str(r, "hostname"))
	}
	hasWeb := false
	for _, fam := range []bool{false, true} {
		k, dst := "ipv4-from", &rec.S.V4
		if fam {
			k, dst = "ipv6-from", &rec.S.V6
		}
		for _, v := range strList(r, k) {
			s, err := engine.ParseSource(v, fam)
			if err != nil {
				return bad("%s: %v", k, err)
			}
			hasWeb = hasWeb || s.Kind == "web"
			*dst = append(*dst, s)
		}
	}
	if len(rec.S.V4) == 0 && len(rec.S.V6) == 0 {
		return bad("no source in ipv4-from or ipv6-from, so it has nothing to publish")
	}
	rec.CheckURL = str(r, "check-url")
	if hasWeb && !strings.HasPrefix(rec.CheckURL, "https://") && !strings.HasPrefix(rec.CheckURL, "http://") {
		return bad("a web: source needs check-url, an http or https URL")
	}
	if hasWeb && strings.HasPrefix(rec.CheckURL, "http://") && !boolOr(r, "allow-plain-http", false) {
		return bad("check-url is plain HTTP, so its answer could be forged and published: use https, or allow-plain-http")
	}
	// The manifest's outbound ports are 80 and 443 (A-712): a URL on another port could never be
	// reached from the sandbox, so it's refused here rather than failing quietly.
	for k, v := range map[string]string{"url": str(r, "url"), "check-url": str(r, "check-url")} {
		if v == "" {
			continue
		}
		u, err := url.Parse(strings.NewReplacer("{", "", "}", "").Replace(v))
		if err != nil {
			return bad("%s: %v", k, err)
		}
		if p := u.Port(); p != "" && !portsAllowed[p] {
			return bad("%s: port %s: the addon may reach ports 80 and 443 only", k, p)
		}
	}
	rec.S.IncludeULA = boolOr(r, "include-ula", false)
	rec.S.OnLoss = str(r, "on-loss")
	if rec.S.OnLoss == "" {
		rec.S.OnLoss = "keep"
	}
	rec.S.Verify = boolOr(r, "verify", true)
	var err error
	for _, d := range []struct {
		k   string
		dst *time.Duration
	}{{"min-interval", &rec.S.MinInterval}, {"refresh", &rec.S.Refresh}, {"check-interval", &rec.S.CheckInterval}} {
		if *d.dst, err = dur(r, d.k, *d.dst); err != nil {
			return bad("%v", err)
		}
	}
	if s := str(r, "check-server"); s != "" {
		if rec.CheckServer, err = netip.ParseAddr(s); err != nil {
			return bad("check-server: %v", err)
		}
	}
	rec.URL, rec.Username, rec.PasswordSet = str(r, "url"), str(r, "username"), secretSet(r, "password")
	rec.AllowHTTP = boolOr(r, "allow-plain-http", false)
	switch rec.Protocol {
	case "dyndns2", "http":
		if rec.S.OnLoss == "remove" {
			return bad("on-loss=remove needs rfc2136: %s can't delete a record", rec.Protocol)
		}
		if !strings.HasPrefix(rec.URL, "https://") && !(rec.AllowHTTP && strings.HasPrefix(rec.URL, "http://")) {
			return bad("url must be https:// (or http:// with allow-plain-http)")
		}
	}
	switch rec.Protocol {
	case "dyndns2":
		if rec.MyIP = str(r, "myip"); rec.MyIP == "" {
			rec.MyIP = "first"
		}
		if strings.Contains(rec.URL, "{") {
			return bad("url: placeholders are for the http protocol; dyndns2 adds hostname and myip itself")
		}
	case "http":
		rec.Method, rec.Headers, rec.Body, rec.ContentType = str(r, "method"), strList(r, "headers"), str(r, "body"), str(r, "content-type")
		if rec.Method == "" {
			rec.Method = "get"
		}
		if rec.Auth = str(r, "auth"); rec.Auth == "" {
			rec.Auth = "basic"
		}
		rec.SuccessStatus, rec.FatalStatus, rec.SuccessText = intList(r, "success-status"), intList(r, "fatal-status"), str(r, "success-text")
		for _, t := range append([]string{rec.URL, rec.Body}, rec.Headers...) {
			if err := protocol.CheckTemplate(t); err != nil {
				return bad("%v", err)
			}
		}
		for _, h := range rec.Headers {
			if n, _, ok := strings.Cut(h, ":"); !ok || strings.TrimSpace(n) == "" || strings.ContainsAny(strings.TrimSpace(n), " \t") {
				return bad("header %q: Name: value", h)
			}
		}
		for _, s := range append(append([]int{}, rec.SuccessStatus...), rec.FatalStatus...) {
			if s < 100 || s > 599 {
				return bad("status %d isn't an HTTP status", s)
			}
		}
	case "rfc2136":
		rec.Zone = strings.TrimSuffix(strings.ToLower(str(r, "zone")), ".")
		rec.KeyName = str(r, "tsig-key-name")
		if rec.Algorithm = str(r, "tsig-algorithm"); rec.Algorithm == "" {
			rec.Algorithm = "hmac-sha256"
		}
		rec.TSIGSet, rec.TCP, rec.TTL = secretSet(r, "tsig-secret"), str(r, "transport") == "tcp", num(r, "ttl", 60)
		if s := str(r, "server"); s == "" {
			return bad("rfc2136 needs server")
		} else if rec.Server, err = netip.ParseAddr(s); err != nil {
			return bad("server: %v", err)
		}
		switch {
		case rec.Zone == "":
			return bad("rfc2136 needs zone")
		case !dnsupdate.Within(rec.S.Hostname, rec.Zone):
			return bad("hostname %s isn't in zone %s", rec.S.Hostname, rec.Zone)
		case rec.KeyName == "" || !rec.TSIGSet:
			return bad("rfc2136 needs tsig-key-name and tsig-secret: an unsigned update is refused by any server worth updating")
		}
		if _, ok := dnsupdate.Algorithms[rec.Algorithm]; !ok || rec.Algorithm == "hmac-sha224" {
			return bad("tsig-algorithm %s isn't offered", rec.Algorithm)
		}
		if rec.Algorithm == "hmac-sha1" {
			rec.Notes = append(rec.Notes, "hmac-sha1 works and isn't recommended (RFC 8945): hmac-sha256 if the server takes it")
		}
		rec.S.CanRemove = true
	default:
		return bad("protocol %q: dyndns2, rfc2136 or http", rec.Protocol)
	}
	return rec, nil
}

// kernelAddresses reads the box's addresses from both families' tables: IPv4 in /ip/address and IPv6 in
// /ipv6/address (A-5222).
func kernelAddresses(ctx context.Context, c *addon.Client) ([]map[string]any, error) {
	rows, err := c.KernelRows(ctx, addrPath)
	if err != nil {
		return nil, err
	}
	rows6, err := c.KernelRows(ctx, addr6Path)
	if err != nil {
		return nil, err
	}
	return append(rows[:len(rows):len(rows)], rows6...), nil
}
