// Package fetch splits a pull in two (M13-3): a child, flintwall-ctr fetch, running as the
// unprivileged user flintwall-ctr, does every network read and writes each blob into a staging
// directory of its own; the manager, as root, reads what the child wrote, checks each blob against
// its digest itself, and only then hands it to the pull's parsers and the unpacker. Registry
// traffic then comes from one fixed uid an output rule can match by owner-user, and no network code
// runs as root.
//
// The child is trusted with nothing: a manifest asked for by digest must be that digest, a blob must
// be its digest and no bigger than asked, a staging entry must be a regular file, and whatever it
// claims a tag's digest is, the manager computes its own.
package fetch

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/container/image"
	"flintwall.org/flintwall/internal/container/registry"
	"flintwall.org/flintwall/internal/netguard"
)

// User is the system user the child runs as, with a fixed uid in the base image's accounts, so an
// output rule's owner-user flintwall-ctr matches pulls whether or not the component is installed.
const (
	User = "flintwall-ctr"
	UID  = 991
)

// Account checks the fetch user's ids as passwd gives them: the fixed uid, and a group that isn't
// root's, so a passwd that's been changed can't make the child root or someone else.
func Account(uid, gid string) (int, int, error) {
	u, err1 := strconv.Atoi(uid)
	g, err2 := strconv.Atoi(gid)
	if err1 != nil || err2 != nil || u != UID || g <= 0 {
		return 0, 0, fmt.Errorf("%s is uid %s gid %s, not uid %d", User, uid, gid, UID)
	}
	return u, g, nil
}

// NotRoot is the child's own check, before it reads a byte: no id of it may be root's.
func NotRoot(uid, euid, gid, egid int) error {
	if uid == 0 || euid == 0 || gid == 0 || egid == 0 {
		return errors.New("fetch runs only as " + User + ", never root")
	}
	return nil
}

// RegistryArgs is a /container/registry row as the core sends it, its password resolved.
type RegistryArgs struct {
	Host        string        `json:"host"`
	Username    string        `json:"username"`
	Password    string        `json:"password"` // base64
	AuthHosts   []string      `json:"auth-hosts"`
	Policy      string        `json:"signature-policy"`
	Keys        []string      `json:"trusted-key"`
	CA          string        `json:"ca-pem"`
	Timeout     time.Duration `json:"pull-timeout"`
	MaxSize     int64         `json:"max-image-size"`
	MaxUnpacked int64         `json:"max-unpacked-size"`
	FetchMemory int64         `json:"fetch-memory-max"` // the child's cgroup memory.max, 0 for DefaultMemory (A-2665)
}

// Client builds the registry client a row describes: TLS 1.2 at least, the row's own CA if it has
// one, never one that skips verification.
func Client(ra RegistryArgs) (*registry.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if ra.CA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ra.CA)) {
			return nil, errors.New("ca-certificate isn't PEM")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	pw, err := base64.StdEncoding.DecodeString(ra.Password)
	if err != nil {
		return nil, errors.New("the password isn't base64")
	}
	// The registry and its auth-hosts are the row's to name, so they may be on a LAN. Anything else
	// the registry redirects to (a blob store) must be https and a public address: a compromised
	// registry cannot make this uid fetch from loopback, the LAN or a link-local service.
	trusted := map[string]bool{hostOnly(ra.Host): true}
	for _, h := range ra.AuthHosts {
		trusted[hostOnly(h)] = true
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if trusted[host] {
			return d.DialContext(ctx, network, addr)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		own, oerr := ownPrefixes()
		if oerr != nil {
			// Fail closed: with the box's own prefixes unknown, any address might be one (A-4067).
			return nil, fmt.Errorf("%s can't be checked against the box's own networks, so it isn't reached: %w", host, oerr)
		}
		for _, ip := range ips {
			if !BlockedAddr(ip) && !OnBox(ip, own) {
				return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
		}
		return nil, fmt.Errorf("%s resolves only to local or private addresses, which a registry's redirect may not reach", host)
	}
	timeout := ra.Timeout
	if timeout <= 0 {
		timeout = DefaultPullTimeout
	}
	return &registry.Client{Host: ra.Host, Username: ra.Username, Password: pw, AuthHosts: ra.AuthHosts,
		HTTP: &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("the registry redirected to %s, which isn't https", req.URL.Redacted())
			}
			if h := req.URL.Hostname(); !trusted[h] {
				if ip, err := netip.ParseAddr(h); err == nil {
					own, oerr := ownPrefixes()
					if oerr != nil {
						return fmt.Errorf("the registry redirected to %s, which can't be checked against the box's own networks: %w", h, oerr)
					}
					if BlockedAddr(ip) || OnBox(ip, own) {
						return fmt.Errorf("the registry redirected to %s, a local or private address", h)
					}
				}
			}
			return nil
		}}, UserAgent: "flintwall-ctr"}, nil
}

// DefaultPullTimeout is pull-timeout's default (600 s), used when the row sent none, so a fetch never
// runs without a bound.
const DefaultPullTimeout = 600 * time.Second

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return strings.Trim(h, "[]")
}

// BlockedAddr says an address is one a redirect from a registry may not reach: loopback, private
// (RFC 1918 and unique-local), link-local, the shared address space 100.64.0.0/10, multicast or
// unspecified, as IPv4 or IPv6, including IPv4 inside an IPv6 address.
func BlockedAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() ||
		reservedAddr(a)
}

// reserved are ranges that are not public hosts: shared space, the IPv4 benchmarking, protocol and
// reserved blocks (with the broadcast address), and the IPv6 prefixes that carry an IPv4 address or
// go nowhere (the well-known and local-use NAT64 prefixes, 6to4, Teredo, discard). The documentation
// ranges are not here: they stand for public hosts in the tests.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("100::/64"),
}

func reservedAddr(a netip.Addr) bool {
	for _, p := range reserved {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// OnBox says a is one of this box's own addresses or inside a prefix of one of its interfaces (an
// IPv6 LAN with global addresses, the WAN address), in either family. A redirect to one is a request
// from the box to itself or to its own network. A prefix of length 0 is ignored.
func OnBox(a netip.Addr, own []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range own {
		if p.Bits() > 0 && p.Masked().Contains(a) {
			return true
		}
	}
	return false
}

// ownPrefixes lists the prefixes of the box's interfaces, or why they can't be read; a test may replace it.
var ownPrefixes = netguard.OwnPrefixes

// Init is the first line the manager sends the child: what to talk to.
type Init struct {
	Registry   RegistryArgs `json:"registry"`
	Repository string       `json:"repository"`
}

// Request is one line from the manager to the child.
type Request struct {
	Op     string `json:"op"` // manifest, blob, referrers or check
	Ref    string `json:"ref,omitempty"`
	Digest string `json:"digest,omitempty"`
	Max    int64  `json:"max,omitempty"`
}

// Response is the child's answer, one line.
type Response struct {
	Body      []byte `json:"body,omitempty"` // a manifest or a referrers index
	MediaType string `json:"media-type,omitempty"`
	Digest    string `json:"digest,omitempty"`
	File      string `json:"file,omitempty"` // a blob's name in the staging directory
	Size      int64  `json:"size,omitempty"`
	Limit     string `json:"pull-limit,omitempty"`
	Kind      string `json:"kind,omitempty"` // not-found or limit, so the manager's errors.Is still works
	Err       string `json:"error,omitempty"`
}

// Remote is what the child fetches from: a registry's repository.
type Remote interface {
	Manifest(ctx context.Context, ref string) ([]byte, string, string, error)
	Blob(ctx context.Context, digest string, w io.Writer, max int64) (int64, error)
	Referrers(ctx context.Context, digest string) (image.Index, error)
	Check(ctx context.Context) error
	Limit() string
}

// Serve is the child: it answers requests from in on out, writing blobs into dir, until in ends.
func Serve(ctx context.Context, in io.Reader, out io.Writer, src Remote, dir string) error {
	dec := json.NewDecoder(bufio.NewReader(in))
	enc := json.NewEncoder(out)
	for {
		var req Request
		if err := dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		resp := answer(ctx, req, src, dir)
		resp.Limit = src.Limit()
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
}

func answer(ctx context.Context, req Request, src Remote, dir string) Response {
	var resp Response
	var err error
	switch req.Op {
	case "manifest":
		resp.Body, resp.MediaType, resp.Digest, err = src.Manifest(ctx, req.Ref)
	case "referrers":
		var ix image.Index
		if ix, err = src.Referrers(ctx, req.Digest); err == nil {
			resp.Body, err = json.Marshal(ix)
		}
	case "check":
		err = src.Check(ctx)
	case "blob":
		var f *os.File
		if f, err = os.CreateTemp(dir, "blob-*"); err != nil {
			break
		}
		resp.Size, err = src.Blob(ctx, req.Digest, f, req.Max)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(f.Name())
			break
		}
		resp.File = filepath.Base(f.Name())
	default:
		err = fmt.Errorf("unknown op %q", req.Op)
	}
	if err != nil {
		resp = Response{Err: err.Error()}
		switch {
		case errors.Is(err, registry.ErrNotFound):
			resp.Kind = "not-found"
		case errors.Is(err, registry.ErrLimit):
			resp.Kind = "limit"
		}
	}
	return resp
}

// Repo is a registry client and repository as the child's Remote.
type Repo struct {
	C    *registry.Client
	Name string
}

func (r Repo) Manifest(ctx context.Context, ref string) ([]byte, string, string, error) {
	return r.C.Manifest(ctx, r.Name, ref)
}
func (r Repo) Blob(ctx context.Context, d string, w io.Writer, max int64) (int64, error) {
	return r.C.Blob(ctx, r.Name, d, w, max)
}
func (r Repo) Referrers(ctx context.Context, d string) (image.Index, error) {
	return r.C.Referrers(ctx, r.Name, d)
}
func (r Repo) Check(ctx context.Context) error { return r.C.Check(ctx) }
func (r Repo) Limit() string                   { return r.C.LastLimit }

// beforeBlobOpen is called with the file's name just before the proxy opens it; tests use it to swap the
// file as a child could.
var beforeBlobOpen func(name string)

// Proxy is the manager's side: a pull.Source whose every answer comes from the child and is checked
// here before the pull sees it.
type Proxy struct {
	mu  sync.Mutex
	enc *json.Encoder
	dec *json.Decoder
	lim *io.LimitedReader // the child's answers, a limit for each
	dir *os.Root          // the child's staging directory
	bad error             // set when an answer broke the stream: the child is not trusted again

	// ends are the pipes to the child, closed when a call's context ends, so a child that is
	// silent, or kept the pipe open through a process of its own, does not hold the call for ever.
	ends []io.Closer

	// Died, if set, says why the child is gone (the kernel killed it at its memory limit): it is
	// added to the error of a call that found the pipe broken.
	Died func() string

	// LastLimit is the registry's last limit headers the child reported, for status.
	LastLimit string
}

// NewProxy talks to a child over w and r, reading its blobs from dir.
func NewProxy(w io.Writer, r io.Reader, dir *os.Root) *Proxy {
	lim := &io.LimitedReader{R: r, N: maxAnswer}
	p := &Proxy{enc: json.NewEncoder(w), dec: json.NewDecoder(bufio.NewReader(lim)), lim: lim, dir: dir}
	for _, x := range []any{r, w} {
		if c, ok := x.(io.Closer); ok {
			p.ends = append(p.ends, c)
		}
	}
	return p
}

// maxAnswer is the most one answer from the child may be: a manifest at its limit, as base64 in JSON,
// and a margin. The child is the part that parses the network's bytes, so it is not trusted with the
// manager's memory (S-8).
const maxAnswer = 2*image.MaxManifest + 64<<10

// gone is the error for a broken pipe to the child, with the reason the manager knows.
func (p *Proxy) gone(err error) error {
	if p.Died != nil {
		if why := p.Died(); why != "" {
			return fmt.Errorf("the fetcher: %s: %w", why, err)
		}
	}
	return fmt.Errorf("the fetcher: %w", err)
}

func (p *Proxy) call(ctx context.Context, req Request) (Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bad != nil {
		return Response{}, p.bad
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	stop := context.AfterFunc(ctx, func() {
		for _, c := range p.ends {
			c.Close()
		}
	})
	defer stop()
	if err := p.enc.Encode(req); err != nil {
		return Response{}, p.gone(err)
	}
	var resp Response
	p.lim.N = maxAnswer
	if err := p.dec.Decode(&resp); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			p.bad = fmt.Errorf("the fetcher did not answer before the pull ended: %w", cerr)
			return Response{}, p.bad
		}
		if p.lim.N <= 0 {
			p.bad = fmt.Errorf("the fetcher's answer is over %d bytes: it is not used again", int64(maxAnswer))
			return Response{}, p.bad
		}
		return Response{}, p.gone(err)
	}
	if resp.Limit != "" {
		p.LastLimit = resp.Limit
	}
	if resp.Err != "" {
		switch resp.Kind {
		case "not-found":
			return resp, fmt.Errorf("%s: %w", resp.Err, registry.ErrNotFound)
		case "limit":
			return resp, fmt.Errorf("%s: %w", resp.Err, registry.ErrLimit)
		}
		return resp, errors.New(resp.Err)
	}
	return resp, nil
}

// Manifest asks the child for a manifest and checks it: by digest, it must be that digest; by tag,
// its digest is computed here, whatever the child says.
func (p *Proxy) Manifest(ctx context.Context, ref string) ([]byte, string, string, error) {
	resp, err := p.call(ctx, Request{Op: "manifest", Ref: ref})
	if err != nil {
		return nil, "", "", err
	}
	if len(resp.Body) > image.MaxManifest {
		return nil, "", "", errors.New("the fetcher's manifest is over 4 MiB")
	}
	dg := image.Digest(resp.Body)
	if strings.HasPrefix(ref, "sha256:") && dg != ref {
		return nil, "", "", fmt.Errorf("the fetcher's manifest for %s is %s", ref, dg)
	}
	if resp.Digest != "" && resp.Digest != dg {
		return nil, "", "", fmt.Errorf("the fetcher named %s's digest %s, but its content is %s", ref, resp.Digest, dg)
	}
	mt, err := image.Kind(resp.Body, resp.MediaType)
	if err != nil {
		return nil, "", "", err
	}
	return resp.Body, mt, dg, nil
}

// Referrers asks the child for a referrers index. Nothing in it is trusted beyond the digests it
// names, which are fetched and checked as manifests.
func (p *Proxy) Referrers(ctx context.Context, digest string) (image.Index, error) {
	resp, err := p.call(ctx, Request{Op: "referrers", Digest: digest})
	if err != nil {
		return image.Index{}, err
	}
	if len(resp.Body) > image.MaxManifest {
		return image.Index{}, errors.New("the fetcher's referrers index is over 4 MiB")
	}
	var ix image.Index
	if err := json.Unmarshal(resp.Body, &ix); err != nil {
		return image.Index{}, fmt.Errorf("the fetcher's referrers index: %w", err)
	}
	return ix, nil
}

// Check asks the child to reach the registry, as the test action does.
func (p *Proxy) Check(ctx context.Context) error {
	_, err := p.call(ctx, Request{Op: "check"})
	return err
}

// Blob asks the child for a blob, then reads the file it wrote: a regular file, no bigger than max,
// whose content is digest, all checked before a byte of it goes to w. The file is removed whatever
// the outcome.
func (p *Proxy) Blob(ctx context.Context, digest string, w io.Writer, max int64) (int64, error) {
	want, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(want) != 64 {
		return 0, fmt.Errorf("%q isn't a sha256 digest", digest)
	}
	resp, err := p.call(ctx, Request{Op: "blob", Digest: digest, Max: max})
	if err != nil {
		return 0, err
	}
	name := resp.File
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return 0, fmt.Errorf("the fetcher named %q as a blob's file", name)
	}
	defer p.dir.Remove(name)
	// Opened first, without waiting and without following a link, and looked at through the descriptor:
	// the child can rename a FIFO into the name between a look at the name and an open, and an open of a
	// FIFO waits for a writer for ever (S-8).
	if beforeBlobOpen != nil {
		beforeBlobOpen(name)
	}
	f, err := p.dir.OpenFile(name, os.O_RDONLY|noFollow|nonBlock, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() {
		return 0, fmt.Errorf("the fetcher's %s isn't a regular file", name)
	}
	if !singleLink(st) {
		return 0, fmt.Errorf("the fetcher's %s has another link", name)
	}
	if st.Size() > max {
		return 0, fmt.Errorf("blob %s is %d bytes, over the limit", digest, st.Size())
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, max+1))
	if err != nil {
		return 0, err
	}
	if n > max {
		return 0, fmt.Errorf("blob %s is over the limit", digest)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return 0, fmt.Errorf("blob %s from the fetcher is sha256:%s", digest, got)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	// The file is the child's: it could change between the hash and the copy, so the copy is checked
	// again as it goes, and a change refused, however late.
	h.Reset()
	m, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(f, n))
	if err != nil {
		return m, err
	}
	if m != n || hex.EncodeToString(h.Sum(nil)) != want {
		return m, fmt.Errorf("blob %s changed while it was read", digest)
	}
	return m, nil
}
