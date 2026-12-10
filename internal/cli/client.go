// Package cli is Flintwall's CLI (05-cli.md): a path-style shell over the REST API on the
// local socket, generated from the schema the core serves. It has no privileges or config
// logic of its own: the core decides everything, and the CLI only types, shows and asks.
package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to the core on its socket.
type Client struct {
	HTTP      *http.Client
	Socket    string
	Session   string
	Candidate string
}

// NewClient returns a client for a socket.
func NewClient(socket string) *Client {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}
	return &Client{Socket: socket, HTTP: &http.Client{Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true}}}
}

// Response is one reply.
type Response struct {
	Status int
	Body   []byte
}

// OK reports a 2xx reply.
func (r Response) OK() bool { return r.Status >= 200 && r.Status < 300 }

// JSON decodes the body.
func (r Response) JSON(v any) error {
	dec := json.NewDecoder(bytes.NewReader(r.Body))
	dec.UseNumber()
	return dec.Decode(v)
}

// Do sends a request. withCandidate sends the candidate, starting one if there isn't one.
func (c *Client) Do(method, target string, body any, withCandidate bool) (Response, error) {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return Response{}, err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://flintwall"+target, rd)
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("X-Flintwall-Via", "cli")
	if c.Session != "" {
		req.Header.Set("X-Flintwall-Session", c.Session)
	}
	if withCandidate {
		id, err := c.EnsureCandidate()
		if err != nil {
			return Response{}, err
		}
		req.Header.Set("X-Flintwall-Candidate", id)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return Response{Status: resp.StatusCode, Body: data}, err
}

// Get reads, through the candidate when there is one, so a session sees what it's editing.
func (c *Client) Get(target string, throughCandidate bool) (Response, error) {
	if throughCandidate && c.Candidate != "" {
		return c.Do(http.MethodGet, target, nil, true)
	}
	return c.Do(http.MethodGet, target, nil, false)
}

// GetPages reads a list that may answer in pages: it follows `next` while `more` is set and answers one body
// whose rows are all of them, so a reader of a view sees every row however the server cut it (a view over
// 1,000 rows answers its first 1,000 and a cursor). A list that is not paged answers as it was. A page that
// says more with no cursor, or a cursor that does not move, is an error and not a loop.
func (c *Client) GetPages(target string, throughCandidate bool) (Response, error) {
	first, err := c.Get(target, throughCandidate)
	if err != nil || !first.OK() {
		return first, err
	}
	type page struct {
		Rows     []json.RawMessage `json:"rows"`
		More     bool              `json:"more"`
		Next     string            `json:"next"`
		Withheld int               `json:"withheld"`
	}
	var p page
	if json.Unmarshal(first.Body, &p) != nil || !p.More {
		return first, nil
	}
	all := p.Rows
	withheld := p.Withheld
	last := ""
	for p.More {
		if p.Next == "" || p.Next == last {
			return Response{}, errors.New("the list says there is more but gives no way to read it")
		}
		last = p.Next
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		r, err := c.Get(target+sep+"after="+url.QueryEscape(p.Next), throughCandidate)
		if err != nil || !r.OK() {
			return r, err
		}
		p = page{}
		if err := json.Unmarshal(r.Body, &p); err != nil {
			return Response{}, err
		}
		all = append(all, p.Rows...)
		withheld += p.Withheld
	}
	doc := map[string]any{"rows": all}
	if withheld > 0 {
		doc["withheld"] = withheld // rows the caller may not read, left out
	}
	body, err := json.Marshal(doc)
	return Response{Status: first.Status, Body: body}, err
}

// EnsureCandidate starts a candidate if this session has none.
func (c *Client) EnsureCandidate() (string, error) {
	if c.Candidate != "" {
		return c.Candidate, nil
	}
	r, err := c.Do(http.MethodPost, "/rest/candidate", map[string]any{}, false)
	if err != nil {
		return "", err
	}
	if !r.OK() {
		return "", errors.New(ProblemText(r.Body))
	}
	var info struct {
		ID string `json:"id"`
	}
	if err := r.JSON(&info); err != nil {
		return "", err
	}
	c.Candidate = info.ID
	return c.Candidate, nil
}

// RestPath builds a REST path, escaping each part, as a key can hold / or :.
func RestPath(path string, rest ...string) string {
	out := "/rest" + path
	for _, r := range rest {
		out += "/" + url.PathEscape(r)
	}
	return out
}

// Hold opens a GET that stays open, such as the session watch or a safe-mode attach, and
// returns a channel that gets the reply's last line when it ends, and a cancel.
func (c *Client) Hold(target string) (<-chan string, func(), error) {
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://flintwall"+target, nil)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	req.Header.Set("X-Flintwall-Session", c.Session)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if resp.StatusCode >= 300 {
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		return nil, nil, errors.New(ProblemText(data))
	}
	out := make(chan string, 1)
	go func() {
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		out <- lines[len(lines)-1]
	}()
	return out, cancel, nil
}

// Reachable reports whether the core answers at all, within a short time.
func (c *Client) Reachable() bool {
	conn, err := net.DialTimeout("unix", c.Socket, 2*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// ProblemText turns a problem document or a commit report into lines for a person.
func ProblemText(data []byte) string {
	var doc struct {
		Status   any    `json:"status"`
		Detail   string `json:"detail"`
		Problems []struct {
			Severity, Code, Path, ID, Field, Message, Shown string
			Standing                                        bool
		} `json:"problems"`
		Failed *struct {
			Step, Subsystem, Error string
		} `json:"failed"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return strings.TrimSpace(string(data))
	}
	// The errors first, as the caller prints the text after "error:"; a warning among them is said as one, and a
	// standing one as acknowledged earlier, not under the error's word.
	var lines, warns []string
	for _, p := range doc.Problems {
		if p.Severity == "notice" {
			continue
		}
		loc := strings.TrimSpace(p.Path)
		switch {
		case p.Shown != "":
			loc += " " + p.Shown
		case p.Field != "":
			loc += " " + p.Field
		}
		line := problemLine(p.Code, strings.TrimSpace(loc), p.Message)
		switch {
		case p.Severity == "warning" && p.Standing:
			warns = append(warns, "warning (acknowledged earlier): "+line)
		case p.Severity == "warning":
			warns = append(warns, "warning: "+line)
		default:
			lines = append(lines, line)
		}
	}
	if doc.Failed != nil {
		lines = append(lines, strings.TrimSpace(doc.Failed.Step+" "+doc.Failed.Subsystem)+": "+doc.Failed.Error)
	}
	if len(lines) == 0 {
		// Nothing but warnings: as they were, with no word of their own.
		for _, w := range warns {
			lines = append(lines, strings.TrimPrefix(strings.TrimPrefix(w, "warning (acknowledged earlier): "), "warning: "))
		}
		warns = nil
	}
	lines = append(lines, warns...)
	if len(lines) == 0 {
		if doc.Detail != "" {
			return doc.Detail
		}
		if s, ok := doc.Status.(string); ok {
			return "commit " + s
		}
		return strings.TrimSpace(string(data))
	}
	return strings.Join(lines, "\n")
}

// problemLine is one problem as a line for a person. The product's code leads it, E- and W- alike, unless
// the message already says it: the typed refusals of the subsystems carry the code beside the message, not
// in it (A-3597).
func problemLine(code, loc, message string) string {
	text := message
	if loc != "" {
		text = loc + ": " + message
	}
	if code == "" || strings.Contains(message, code) {
		return text
	}
	if loc != "" {
		return code + " " + text
	}
	return code + ": " + text
}

// errorf is an error with an exit code.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// Exit codes (05-cli).
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitRefused  = 3
	ExitReverted = 4
)

func usageErr(format string, a ...any) error {
	return &exitError{code: ExitUsage, msg: fmt.Sprintf(format, a...)}
}

func refusedErr(msg string) error { return &exitError{code: ExitRefused, msg: msg} }

// fromResponse turns a refused reply into an error with the right exit code.
func fromResponse(r Response) error {
	if r.OK() {
		return nil
	}
	code := ExitError
	switch r.Status {
	case http.StatusConflict:
		code = ExitRefused
	}
	return &exitError{code: code, msg: ProblemText(r.Body)}
}

// ErrorLine writes a command's error as one line, error: and its text. An error with no text says nothing
// more: what it had to say was written already, as a command's usage is for its path typed alone (A-5500).
func ErrorLine(w io.Writer, err error) {
	if msg := err.Error(); msg != "" {
		fmt.Fprintln(w, "error:", msg)
	}
}

// CodeOf is an error's exit code.
func CodeOf(err error) int {
	if err == nil {
		return ExitOK
	}
	var e *exitError
	if errors.As(err, &e) {
		return e.code
	}
	return ExitError
}

// Download fetches a file the core made for this session, from the href an action's answer gave, and
// writes it to w as it arrives, so a file of any size passes through without being held. It answers
// the number of bytes and their SHA-256, and the hash the core said the file has, for the caller to
// compare.
func (c *Client) Download(href string, w io.Writer) (n int64, sum, want string, err error) {
	req, err := http.NewRequest(http.MethodGet, "http://flintwall"+href, nil)
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("X-Flintwall-Via", "cli")
	if c.Session != "" {
		req.Header.Set("X-Flintwall-Session", c.Session)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return 0, "", "", errors.New(ProblemText(body))
	}
	h := sha256.New()
	n, err = io.Copy(io.MultiWriter(w, h), resp.Body)
	if err == nil && resp.ContentLength >= 0 && n != resp.ContentLength {
		err = io.ErrUnexpectedEOF
	}
	return n, hex.EncodeToString(h.Sum(nil)), resp.Header.Get("X-Content-SHA256"), err
}
