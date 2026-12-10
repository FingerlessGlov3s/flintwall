// Package fetch is the box's index client (UPD-FETCH-1, A-1349 to A-1352): it fetches the signed
// release index from the configured sources, verifies it with package index, keeps the last
// version and the last bytes it accepted so a mirror can't roll it back, refuses one that has
// expired, and says which releases are on offer. It installs nothing (D-17).
//
// One fixed User-Agent and no other identifying data go out: no box id, no version, no cookies.
// The release download (and its download-rate and download-via) is not here: this is the index.
package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// UserAgent is the only thing about the box that a fetch carries (settings: check-interval).
const UserAgent = "Flintwall-update/1"

// Codes, beside package index's E-UPDATE-INDEX-SIG and -OLD.
const (
	ErrFetch   = "E-UPDATE-INDEX-FETCH"   // no source could be read
	ErrExpired = "E-UPDATE-INDEX-EXPIRED" // the newest valid index is past its expiry
	ErrState   = "E-UPDATE-INDEX-STATE"   // the kept last-index record can't be read or written
	ErrConfig  = "E-UPDATE-INDEX-CONFIG"  // a source, CA or proxy that isn't usable
)

// Limits on the settings.
const (
	MinSources = 1
	MaxSources = 8
	// MaxSignature bounds a .minisig, which is a few hundred bytes.
	MaxSignature = 8 << 10
)

// Error is a refusal with its code.
type Error struct{ Code, Msg string }

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

// Config is the fetch's settings: /system/update's source, source-ca, proxy and proxy-password.
type Config struct {
	Sources       []string // base URLs, 1 to 8; the index is <source>/index.json and index.json.minisig
	SourceCA      []byte   // PEM, added to the system roots; empty is none
	Proxy         string   // an http:// URL, reached by CONNECT for https; empty is none
	ProxyPassword string
	MaxBytes      int64         // the index's size cap; 0 takes MaxIndex
	Timeout       time.Duration // for one source, both files; 0 takes 30s
	// Fetched, if set, is what a check reads in place of the network: the unprivileged half already
	// fetched each source (package-level Fetched). A source it has no entry for fails.
	Fetched *Fetched
	// Control, if set, runs on every socket before it connects: the download marks its traffic with it.
	Control func(network, address string, c syscall.RawConn) error
}

// MaxIndex is the default size cap, as index.MaxBytes.
const MaxIndex = 1 << 20

// Validated sources, and a warning for each that is plain http.
func (c Config) sources() (urls []*url.URL, warns []string, err error) {
	if len(c.Sources) < MinSources || len(c.Sources) > MaxSources {
		return nil, nil, &Error{ErrConfig, fmt.Sprintf("%d sources, and there must be %d to %d", len(c.Sources), MinSources, MaxSources)}
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		u, err := url.Parse(s)
		offline := u != nil && u.Scheme == "file" && c.Fetched != nil // a staged index, already read
		if err != nil || (!offline && (u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "")) {
			return nil, nil, &Error{ErrConfig, fmt.Sprintf("source %q isn't an https:// or http:// URL", redact(s))}
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return nil, nil, &Error{ErrConfig, fmt.Sprintf("source %q has a query or fragment", redact(s))}
		}
		if seen[u.String()] {
			return nil, nil, &Error{ErrConfig, fmt.Sprintf("source %q is listed twice", redact(s))}
		}
		seen[u.String()] = true
		if u.Scheme == "http" {
			warns = append(warns, fmt.Sprintf("source %s is plain http: the signature gives integrity, but nothing is private", u.Redacted()))
		}
		urls = append(urls, u)
	}
	return urls, warns, nil
}

func redact(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Redacted()
	}
	return "(unparseable)"
}

// Client builds the HTTP client: system roots plus the source CA, the proxy, and the timeouts.
func (c Config) Client() (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if len(c.SourceCA) > 0 {
		if !pool.AppendCertsFromPEM(c.SourceCA) {
			return nil, &Error{ErrConfig, "source-ca holds no certificate"}
		}
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: -1, Control: c.Control}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		Proxy:                 nil,
	}
	if c.Proxy != "" {
		p, err := url.Parse(c.Proxy)
		if err != nil || p.Host == "" || (p.Scheme != "http" && p.Scheme != "https") {
			return nil, &Error{ErrConfig, fmt.Sprintf("proxy %q isn't an http:// URL", redact(c.Proxy))}
		}
		if c.ProxyPassword != "" {
			user := ""
			if p.User != nil {
				user = p.User.Username()
			}
			p.User = url.UserPassword(user, c.ProxyPassword)
		}
		tr.Proxy = http.ProxyURL(p)
	}
	return &http.Client{
		Transport: tr,
		// A redirect may not go from https to http, and not far.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("a redirect from https to plain http")
			}
			return nil
		},
	}, nil
}

// get reads one URL, up to limit bytes: more is an error, never a truncation.
func get(ctx context.Context, cl *http.Client, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", path(u), resp.Status)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%s is %d bytes, over the %d allowed", path(u), resp.ContentLength, limit)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is over the %d bytes allowed", path(u), limit)
	}
	return b, nil
}

func path(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Redacted()
	}
	return "(url)"
}

// fetchOne reads a source's index and its signature.
func fetchOne(ctx context.Context, cl *http.Client, base *url.URL, max int64, timeout time.Duration) (data []byte, sig string, err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	b := *base
	b.Path = strings.TrimRight(b.Path, "/")
	b.RawPath = ""
	idx, sg := b, b
	idx.Path += "/index.json"
	sg.Path += "/index.json.minisig"
	if data, err = get(ctx, cl, idx.String(), max); err != nil {
		return nil, "", err
	}
	s, err := get(ctx, cl, sg.String(), MaxSignature)
	if err != nil {
		return nil, "", err
	}
	return data, string(s), nil
}
