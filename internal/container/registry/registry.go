// Package registry is a client of the OCI distribution API, over HTTPS only. It fetches manifests,
// blobs and referrers for one /container/registry row, with its credentials. A registry's token flow
// names where credentials go: the realm must be the registry's own host or one of its auth-hosts, so
// a registry can't have the box send its password anywhere else.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/container/image"
)

// Client talks to one registry.
type Client struct {
	Host      string // host[:port]
	Username  string
	Password  []byte
	AuthHosts []string
	HTTP      *http.Client // its transport carries the registry's CA; never one that skips verification
	UserAgent string

	mu     sync.Mutex
	tokens map[string]string // scope to bearer token
	basic  bool              // the registry asked for basic authentication
	// LastLimit is the last rate limit headers seen, for status.
	LastLimit string
}

// ErrLimit is a pull the registry refused for its rate limit.
var ErrLimit = errors.New("the registry's pull limit was reached")

// ErrNotFound is a manifest, blob or referrers list the registry doesn't have.
var ErrNotFound = errors.New("not found")

// Error is a registry's refusal, with its status.
type Error struct {
	Status int
	Body   string
}

func (e *Error) Error() string { return fmt.Sprintf("registry answered %d: %s", e.Status, e.Body) }

func (c *Client) base() string { return "https://" + c.Host }

// Check reports whether the registry answers and accepts the credentials, as the test action does.
func (c *Client) Check(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, c.base()+"/v2/", "", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Manifest fetches a manifest or index by tag or digest, and returns it with its media type and
// digest. By digest, the content must be that digest. By tag, a Docker-Content-Digest header that
// disagrees with the content is refused.
func (c *Client) Manifest(ctx context.Context, repo, ref string) ([]byte, string, string, error) {
	resp, err := c.do(ctx, http.MethodGet, c.base()+"/v2/"+repo+"/manifests/"+ref, "repository:"+repo+":pull", map[string]string{"Accept": strings.Join(image.ManifestTypes, ", ")})
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.ContentLength > image.MaxManifest {
		return nil, "", "", fmt.Errorf("a manifest of %d bytes", resp.ContentLength)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, image.MaxManifest+1))
	if err != nil {
		return nil, "", "", err
	}
	if len(b) > image.MaxManifest {
		return nil, "", "", errors.New("a manifest over 4 MiB")
	}
	dg := image.Digest(b)
	if strings.HasPrefix(ref, "sha256:") && dg != ref {
		return nil, "", "", fmt.Errorf("the registry served %s for %s", dg, ref)
	}
	if h := resp.Header.Get("Docker-Content-Digest"); h != "" && h != dg {
		return nil, "", "", fmt.Errorf("the registry says %s and served %s", h, dg)
	}
	mt, err := image.Kind(b, resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, "", "", err
	}
	return b, mt, dg, nil
}

// Blob copies a blob into w, at most max bytes. The caller checks the digest of what was written
// before parsing any of it.
func (c *Client) Blob(ctx context.Context, repo, digest string, w io.Writer, max int64) (int64, error) {
	resp, err := c.do(ctx, http.MethodGet, c.base()+"/v2/"+repo+"/blobs/"+digest, "repository:"+repo+":pull", nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > max {
		return 0, fmt.Errorf("blob %s is %d bytes, over the limit", digest, resp.ContentLength)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err == nil && n > max {
		err = fmt.Errorf("blob %s is over the limit", digest)
	}
	return n, err
}

// Referrers lists an image's referrers (OCI 1.1). A registry without the API gives none.
func (c *Client) Referrers(ctx context.Context, repo, digest string) (image.Index, error) {
	resp, err := c.do(ctx, http.MethodGet, c.base()+"/v2/"+repo+"/referrers/"+digest, "repository:"+repo+":pull", map[string]string{"Accept": image.OCIIndex})
	if errors.Is(err, ErrNotFound) {
		return image.Index{}, nil
	}
	if err != nil {
		return image.Index{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, image.MaxManifest))
	if err != nil {
		return image.Index{}, err
	}
	return image.ParseIndex(b)
}

// do sends a request, answering one authentication challenge.
func (c *Client) do(ctx context.Context, method, u, scope string, hdr map[string]string) (*http.Response, error) {
	for try := 0; try < 2; try++ {
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return nil, err
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		c.authorize(req, scope)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		c.noteLimit(resp.Header)
		switch {
		case resp.StatusCode == http.StatusUnauthorized && try == 0:
			ch := resp.Header.Get("WWW-Authenticate")
			resp.Body.Close()
			if err := c.challenge(ctx, ch, scope); err != nil {
				return nil, err
			}
			continue
		case resp.StatusCode == http.StatusTooManyRequests:
			resp.Body.Close()
			return nil, fmt.Errorf("%w (%s)", ErrLimit, c.LastLimit)
		case resp.StatusCode == http.StatusNotFound:
			resp.Body.Close()
			return nil, ErrNotFound
		case resp.StatusCode >= 300:
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			return nil, &Error{Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
		}
		return resp, nil
	}
	return nil, errors.New("the registry refused the credentials")
}

func (c *Client) authorize(req *http.Request, scope string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Credentials go to the registry's own host only: a redirect elsewhere, as to a blob store,
	// carries none, which net/http also makes sure of.
	if req.URL.Host != c.Host {
		return
	}
	if t, ok := c.tokens[scope]; ok {
		req.Header.Set("Authorization", "Bearer "+t)
		return
	}
	if c.basic && c.Username != "" {
		req.SetBasicAuth(c.Username, string(c.Password))
	}
}

func (c *Client) noteLimit(h http.Header) {
	var parts []string
	for _, k := range []string{"RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"} {
		if v := h.Get(k); v != "" {
			parts = append(parts, strings.ToLower(k)+"="+v)
		}
	}
	if len(parts) > 0 {
		c.mu.Lock()
		c.LastLimit = strings.Join(parts, " ")
		c.mu.Unlock()
	}
}

// challenge answers WWW-Authenticate: Basic sends the credentials next time, Bearer fetches a token
// from the realm, which must be https on the registry's host or an auth-host.
func (c *Client) challenge(ctx context.Context, header, scope string) error {
	kind, params := parseChallenge(header)
	switch kind {
	case "basic":
		if c.Username == "" {
			return errors.New("the registry wants a username and password, and none is set")
		}
		c.mu.Lock()
		c.basic = true
		c.mu.Unlock()
		return nil
	case "bearer":
	default:
		return fmt.Errorf("the registry asked for %q authentication", header)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != "https" || realm.Host == "" {
		return fmt.Errorf("the token realm %q isn't an https URL", params["realm"])
	}
	if realm.Host != c.Host && !slices.Contains(c.AuthHosts, realm.Host) && !slices.Contains(c.AuthHosts, realm.Hostname()) {
		return fmt.Errorf("the token realm %s isn't the registry's host or one of its auth-hosts, so no credentials were sent", realm.Host)
	}
	key := scope // the token is kept for what the caller asked, whatever scope the registry named
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	if s := params["scope"]; s != "" {
		scope = s
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	if c.Username != "" {
		req.SetBasicAuth(c.Username, string(c.Password))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the token realm answered %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&tok); err != nil {
		return fmt.Errorf("the token realm's answer: %w", err)
	}
	t := tok.Token
	if t == "" {
		t = tok.AccessToken
	}
	if t == "" {
		return errors.New("the token realm gave no token")
	}
	c.mu.Lock()
	if c.tokens == nil {
		c.tokens = map[string]string{}
	}
	c.tokens[key] = t
	c.mu.Unlock()
	return nil
}

// parseChallenge reads `Bearer realm="...",service="...",scope="..."`.
func parseChallenge(h string) (string, map[string]string) {
	kind, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params := map[string]string{}
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(v, `"`) {
			end := strings.Index(v[1:], `"`)
			if end < 0 {
				break
			}
			params[k], rest = v[1:end+1], v[end+2:]
		} else {
			val, r, _ := strings.Cut(v, ",")
			params[k], rest = strings.TrimSpace(val), r
		}
	}
	return strings.ToLower(kind), params
}

// Timeout bounds a whole pull, pull-timeout.
func Timeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		d = 10 * time.Minute
	}
	return context.WithTimeout(ctx, d)
}
