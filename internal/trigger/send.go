package trigger

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/netguard"
)

// Request is one attempt at a delivery, with its headers complete: what the sender process is
// given. It carries the Authorization header, so it only ever goes over a pipe, never to disk.
type Request struct {
	URL      string            `json:"url"`
	Method   string            `json:"method"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body"`
	Timeout  time.Duration     `json:"timeout"`
	Insecure bool              `json:"insecure,omitempty"`
	// AllowLocal lets the request go to the box itself (A-3600): the sender checks the address it connects to.
	AllowLocal bool `json:"allow-local,omitempty"`
}

// Result is what an attempt came to: a 2xx status is delivered.
type Result struct {
	Status int    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

// OK reports a delivery.
func (r Result) OK() bool { return r.Error == "" && r.Status >= 200 && r.Status < 300 }

func (r Result) String() string {
	if r.Error != "" {
		return r.Error
	}
	return fmt.Sprintf("HTTP %d", r.Status)
}

// DefaultTimeout is one attempt's limit when a request names none, in this process and through the helper.
const DefaultTimeout = 10 * time.Second

// Do makes the request in this process: fw-notify's work, and tests'. Redirects aren't followed, so
// a webhook can't be bounced somewhere its URL didn't name.
func Do(ctx context.Context, r Request) Result {
	if r.Timeout <= 0 {
		r.Timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	var body io.Reader
	if r.Method != http.MethodGet {
		body = strings.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, r.URL, body)
	if err != nil {
		return Result{Error: err.Error()}
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	dialer := &net.Dialer{Control: netguard.Control(r.AllowLocal)}
	tr := &http.Transport{Proxy: nil, DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: r.Insecure, MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return Result{Error: err.Error()}
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return Result{Status: resp.StatusCode}
}

// Sender sends one attempt.
type Sender interface {
	Send(ctx context.Context, r Request) Result
}

// InProcess sends from the calling process: tests only, as the box sends as flintwall-notify.
type InProcess struct{}

// Send implements Sender.
func (InProcess) Send(ctx context.Context, r Request) Result { return Do(ctx, r) }

// Helper sends through fw-notify, run as the flintwall-notify user, so a webhook leaves the box as
// a uid the firewall can match (owner-user=flintwall-notify) and the core's privileges never touch
// a remote server's answer (audit: "Who sends webhooks").
type Helper struct {
	Path     string
	UID, GID uint32
	// Ready is false when the user wasn't found: nothing is sent, and deliveries wait, which is
	// failing closed.
	Ready bool
}

// ErrNoNotifyUser is a send with no flintwall-notify user on the box.
var ErrNoNotifyUser = errors.New("there's no flintwall-notify user, so webhooks wait in the queue")

// Send implements Sender.
func (h Helper) Send(ctx context.Context, r Request) Result {
	if !h.Ready {
		return Result{Error: ErrNoNotifyUser.Error()}
	}
	in, err := json.Marshal(r)
	if err != nil {
		return Result{Error: err.Error()}
	}
	// The helper times the attempt out itself; this limit is only for a helper that hangs, so it is the
	// attempt's own limit, the default when there is none, and a margin.
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	out, err := h.Run(ctx, in, timeout+5*time.Second)
	if err != nil {
		return Result{Error: "fw-notify: " + err.Error()}
	}
	var res Result
	if err := json.Unmarshal(out, &res); err != nil {
		return Result{Error: "fw-notify's answer: " + err.Error()}
	}
	return res
}

// Run runs the helper as the notify user with in on its standard input and no environment, and gives
// what it wrote. limit is for a helper that hangs. It is what alarm mail goes by too.
func (h Helper) Run(ctx context.Context, in []byte, limit time.Duration) ([]byte, error) {
	if !h.Ready {
		return nil, ErrNoNotifyUser
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.Path)
	cmd.Stdin = bytes.NewReader(in)
	cmd.Env = []string{}
	asUser(cmd, h.UID, h.GID)
	return cmd.Output()
}
