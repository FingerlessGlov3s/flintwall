package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"flintwall.org/flintwall/addons/ddns/engine"
)

// Form is the generic HTTP form (A-337): a URL template, a method, headers, a body, and which
// status or text means success. Placeholders are {hostname}, {ipv4}, {ipv6}, {ip}, {username} and
// {password}; each address placeholder is the family's addresses comma separated, and {ip} is all
// of them. A value is escaped for where it lands: query-escaped in the URL, JSON-escaped in a JSON
// body, form-escaped in a form body, and refused in a header if it holds a line break.
type Form struct {
	URL         string
	Method      string
	Headers     []string // "Name: value"
	Body        string
	ContentType string
	Username    string
	Password    string
	// Auth is basic (sent when there's a username) or none.
	Auth string
	// SuccessStatus are the statuses that mean success; empty is any 2xx.
	SuccessStatus []int
	// SuccessText, when set, must be in the body as well.
	SuccessText string
	// FatalStatus are statuses that stop the record until its config changes; empty is 401 and
	// 403. Any other failure backs off.
	FatalStatus []int
	AllowHTTP   bool
	Client      *http.Client
}

var placeholder = regexp.MustCompile(`\{[a-z0-9-]*\}`)

// Placeholders are the names a template may hold.
var Placeholders = []string{"hostname", "ipv4", "ipv6", "ip", "username", "password"}

// CheckTemplate refuses a placeholder that isn't one.
func CheckTemplate(t string) error {
	for _, m := range placeholder.FindAllString(t, -1) {
		if !slices.Contains(Placeholders, strings.Trim(m, "{}")) {
			return fmt.Errorf("%s isn't a placeholder: {%s}", m, strings.Join(Placeholders, "}, {"))
		}
	}
	return nil
}

func (f Form) values(u engine.Update) map[string]string {
	all := append(append(u.V4[:0:0], u.V4...), u.V6...)
	return map[string]string{"hostname": u.Hostname, "ipv4": joined(u.V4), "ipv6": joined(u.V6), "ip": joined(all),
		"username": f.Username, "password": f.Password}
}

func expand(t string, vals map[string]string, esc func(string) string) string {
	return placeholder.ReplaceAllStringFunc(t, func(m string) string {
		v, ok := vals[strings.Trim(m, "{}")]
		if !ok {
			return m
		}
		return esc(v)
	})
}

func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// Request builds the request, for Send and for tests.
func (f Form) Request(ctx context.Context, u engine.Update) (*http.Request, error) {
	for _, t := range append([]string{f.URL, f.Body}, f.Headers...) {
		if err := CheckTemplate(t); err != nil {
			return nil, err
		}
	}
	vals := f.values(u)
	raw := expand(f.URL, vals, url.QueryEscape)
	if err := checkURL(raw, f.AllowHTTP); err != nil {
		return nil, err
	}
	if _, err := url.Parse(raw); err != nil {
		return nil, fmt.Errorf("the URL: %s", cause(err))
	}
	var body string
	if f.Body != "" {
		esc := func(s string) string { return s }
		switch ct, _, _ := strings.Cut(strings.ToLower(f.ContentType), ";"); strings.TrimSpace(ct) {
		case "application/json":
			esc = jsonEscape
		case "application/x-www-form-urlencoded":
			esc = url.QueryEscape
		}
		body = expand(f.Body, vals, esc)
	}
	method := f.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, raw, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body == "" {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	req.Header.Set("User-Agent", UserAgent)
	if f.ContentType != "" && body != "" {
		req.Header.Set("Content-Type", f.ContentType)
	}
	for _, h := range f.Headers {
		name, v, ok := strings.Cut(h, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t\r\n") {
			return nil, fmt.Errorf("header %q: Name: value", h)
		}
		v = expand(strings.TrimSpace(v), vals, func(s string) string { return s })
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("header %s: a value with a line break", name)
		}
		req.Header.Set(name, v)
	}
	if f.Auth != "none" && f.Username != "" {
		req.SetBasicAuth(f.Username, f.Password)
	}
	return req, nil
}

// Send sends one update. The password, and the username when the template uses it, never reach the
// result's message, which goes to row status and logs.
func (f Form) Send(ctx context.Context, u engine.Update) engine.Result {
	r := f.send(ctx, u)
	secrets := []string{f.Password}
	if strings.Contains(f.URL+f.Body+strings.Join(f.Headers, "\n"), "{username}") {
		secrets = append(secrets, f.Username)
	}
	r.Message = scrub(r.Message, secrets...)
	return r
}

func (f Form) send(ctx context.Context, u engine.Update) engine.Result {
	req, err := f.Request(ctx, u)
	if err != nil {
		return fatal("%s", cause(err))
	}
	c := f.Client
	if c == nil {
		c = BoundClient(u.Local4, u.Local6)
	}
	resp, err := c.Do(req)
	if err != nil {
		return retry("no answer: %s", cause(err))
	}
	defer resp.Body.Close()
	body := readBody(resp)
	ok := resp.StatusCode >= 200 && resp.StatusCode <= 299
	if len(f.SuccessStatus) > 0 {
		ok = slices.Contains(f.SuccessStatus, resp.StatusCode)
	}
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	if l := firstLine(body); l != "" {
		msg += ": " + l
	}
	if ok && f.SuccessText != "" && !strings.Contains(body, f.SuccessText) {
		return retry("%s, without the success text", msg)
	}
	if ok {
		return engine.Result{Outcome: engine.OK, Message: msg}
	}
	fatalStatus := f.FatalStatus
	if len(fatalStatus) == 0 {
		fatalStatus = []int{http.StatusUnauthorized, http.StatusForbidden}
	}
	if slices.Contains(fatalStatus, resp.StatusCode) {
		return fatal("%s", msg)
	}
	return retry("%s", msg)
}
