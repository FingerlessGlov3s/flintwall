package remote

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// S3Config is one S3-compatible bucket and prefix.
type S3Config struct {
	Endpoint    string // "https://host[:port]" or "http://host[:port]"; an IPv6 literal in brackets
	Region      string // "" means us-east-1
	Bucket      string
	Prefix      string // put in front of every name, e.g. "box1/"; may be ""
	AccessKey   string
	SecretKey   string
	VirtualHost bool           // false (the default) is path-style, https://host/bucket/key, which every S3-compatible server takes
	RootCAs     *x509.CertPool // nil means the system's
	LocalAddr   netip.Addr     // optional source address; the zero Addr lets the kernel choose
	Timeout     time.Duration  // per request; 0 means 60s
}

type s3Target struct {
	scheme  string
	host    string // the endpoint's host:port, without the bucket
	bucket  string
	prefix  string
	virtual bool
	signer  signer
	client  *http.Client // every request but a file's data, each within the timeout
	stream  *http.Client // a file's data: no limit on the whole, the stall watch instead
	tr      *http.Transport
	timeout time.Duration
}

// NewS3 checks the configuration and sets up the HTTP client. It doesn't contact the server: the
// first request does.
func NewS3(c S3Config) (Target, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("s3: endpoint %q: must be https://host[:port] or http://host[:port], with nothing after the host", c.Endpoint)
	}
	if c.Bucket == "" || len(c.Bucket) > 255 || strings.ContainsFunc(c.Bucket, func(r rune) bool {
		return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '.' || r == '-' || r == '_')
	}) {
		return nil, fmt.Errorf("s3: bucket %q: must be letters, digits, dots, hyphens and underscores", c.Bucket)
	}
	if strings.HasPrefix(c.Prefix, "/") || strings.ContainsFunc(c.Prefix, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, fmt.Errorf("s3: prefix %q: must not start with / or contain control characters", c.Prefix)
	}
	region := c.Region
	if region == "" {
		region = "us-east-1"
	}
	if strings.ContainsAny(region, "/ \t\r\n") {
		return nil, fmt.Errorf("s3: region %q is not a region name", region)
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return nil, errors.New("s3: both an access key and a secret key are needed")
	}
	if c.VirtualHost {
		if _, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil {
			return nil, fmt.Errorf("s3: endpoint %q is an address, which can't carry the bucket name; use path-style", c.Endpoint)
		}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	if c.LocalAddr.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: c.LocalAddr.AsSlice(), Zone: c.LocalAddr.Zone()}
	}
	tr := &http.Transport{
		// No proxy from the environment: the box's traffic goes where its routing says.
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   timeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
		// A file's data has no limit on the whole; the reply to it must start within the timeout.
		ResponseHeaderTimeout: timeout,
	}
	return &s3Target{
		scheme:  u.Scheme,
		host:    u.Host,
		bucket:  c.Bucket,
		prefix:  c.Prefix,
		virtual: c.VirtualHost,
		signer:  signer{accessKey: c.AccessKey, secretKey: c.SecretKey, region: region},
		tr:      tr,
		timeout: timeout,
		stream: &http.Client{Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		client: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			// A redirect would mean re-signing for another host; refuse it and show the status.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// request builds and signs a request for a key, or for the bucket itself when key is "".
func (t *s3Target) request(ctx context.Context, method, key string, query url.Values, body []byte, hdr map[string]string) (*http.Request, error) {
	host, p := t.host, "/"+t.bucket
	if t.virtual {
		host, p = t.bucket+"."+t.host, ""
	}
	if key != "" || t.virtual {
		p += "/" + key
	}
	u := &url.URL{Scheme: t.scheme, Host: host, Path: p, RawPath: canonicalURI(p), RawQuery: encodeQuery(query)}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, err
	}
	// Headers go in before signing, which covers every header the request has.
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	hash := emptySHA256
	if body != nil {
		hash = sha256Hex(body)
	}
	if err := t.signer.sign(req, hash, time.Now()); err != nil {
		return nil, err
	}
	return req, nil
}

// do sends a request and reads the reply, which is turned into an error unless its status is one
// of ok.
func (t *s3Target) do(ctx context.Context, what, method, key string, query url.Values, body []byte, ok ...int) ([]byte, error) {
	return t.doWith(ctx, what, method, key, query, body, nil, ok...)
}

func (t *s3Target) doWith(ctx context.Context, what, method, key string, query url.Values, body []byte, hdr map[string]string, ok ...int) ([]byte, error) {
	req, err := t.request(ctx, method, key, query, body, hdr)
	if err != nil {
		return nil, fmt.Errorf("s3 %s: %w", what, err)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 %s: %w", what, err)
	}
	defer resp.Body.Close()
	for _, code := range ok {
		if resp.StatusCode == code {
			data, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
			if err != nil {
				return nil, fmt.Errorf("s3 %s: reading the reply: %w", what, err)
			}
			if len(data) > maxReply {
				return nil, fmt.Errorf("s3 %s: reply is larger than the %d bytes allowed", what, maxReply)
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("s3 %s: %w", what, replyError(resp))
}

// s3Error is the XML error body S3 sends. Only the code and message are kept: other fields, such
// as the string to sign, aren't useful to show and could grow to carry more than they should.
type s3Error struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

// statusError is a reply that wasn't one of the statuses asked for. Its text is the status and
// what the server said; a missing key matches fs.ErrNotExist.
type statusError struct {
	status   int
	msg      string
	notExist bool
}

func (e *statusError) Error() string {
	if e.notExist {
		return e.msg + ": " + fs.ErrNotExist.Error()
	}
	return e.msg
}

func (e *statusError) Unwrap() error {
	if e.notExist {
		return fs.ErrNotExist
	}
	return nil
}

// statusOf is the HTTP status in an error from do, or 0.
func statusOf(err error) int {
	var se *statusError
	if errors.As(err, &se) {
		return se.status
	}
	return 0
}

func replyError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e s3Error
	_ = xml.Unmarshal(body, &e)
	msg := resp.Status
	if e.Code != "" {
		msg += ": " + clean(e.Code)
	}
	if e.Message != "" {
		msg += ": " + clean(e.Message)
	}
	return &statusError{status: resp.StatusCode, msg: msg,
		notExist: resp.StatusCode == http.StatusNotFound && (e.Code == "" || e.Code == "NoSuchKey")}
}

// clean keeps a server's text to one short line.
func clean(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ' ' }), " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// singlePutMax is the biggest file sent in one put; a bigger one is a multipart upload of parts of
// partSize, or more for a file that would need more than maxParts of them (A-2713).
const (
	singlePutMax = 16 << 20
	partSize     = 16 << 20
	maxParts     = 10000
)

func (t *s3Target) Put(ctx context.Context, name string, r io.Reader, size int64) error {
	if err := checkName(name); err != nil {
		return err
	}
	if size < 0 {
		return fmt.Errorf("s3 put %s: no size", name)
	}
	if size > singlePutMax {
		return t.putMultipart(ctx, name, r, size)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return fmt.Errorf("s3 put %s: the file is shorter than its %d bytes: %w", name, size, err)
	}
	if err := atEnd(r); err != nil {
		return fmt.Errorf("s3 put %s: %w", name, err)
	}
	return t.putOne(ctx, name, data)
}

// atEnd says whether a reader has nothing more.
func atEnd(r io.Reader) error {
	var one [1]byte
	if n, _ := io.ReadFull(r, one[:]); n != 0 {
		return errors.New("the file is longer than its size")
	}
	return nil
}

func (t *s3Target) putOne(ctx context.Context, name string, data []byte) error {
	key := t.prefix + name
	// The object is stored only if there is none under the key, so a backup is never replaced.
	_, err := t.doWith(ctx, "put "+name, http.MethodPut, key, nil, data, map[string]string{"If-None-Match": "*"}, http.StatusOK)
	switch statusOf(err) {
	case http.StatusPreconditionFailed:
		return fmt.Errorf("s3 put %s: there is an object under the name already, and it is not replaced: %w", name, fs.ErrExist)
	case http.StatusNotImplemented:
		// A store that can't make a write conditional says so; the key is checked first instead,
		// which leaves a moment between the check and the write. Names have a random part, so
		// two writers of one name in that moment are not expected (A-505).
		if err := t.free(ctx, name); err != nil {
			return err
		}
		_, err = t.do(ctx, "put "+name, http.MethodPut, key, nil, data, http.StatusOK)
	}
	return err
}

// free says whether there is no object under the name: nil when there is none.
func (t *s3Target) free(ctx context.Context, name string) error {
	_, err := t.do(ctx, "check "+name, http.MethodHead, t.prefix+name, nil, nil, http.StatusOK)
	switch {
	case err == nil:
		return fmt.Errorf("s3 put %s: there is an object under the name already, and it is not replaced: %w", name, fs.ErrExist)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return nil
}

type initiateResult struct {
	UploadID string `xml:"UploadId"`
}

type completePart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

type completeUpload struct {
	XMLName xml.Name       `xml:"CompleteMultipartUpload"`
	Parts   []completePart `xml:"Part"`
}

// putMultipart sends a big file in parts, one in memory at a time. The name is checked free first,
// and the upload is completed only if it still is (If-None-Match), so a backup is never replaced;
// anything that fails aborts the upload, so no parts are left at the store.
func (t *s3Target) putMultipart(ctx context.Context, name string, r io.Reader, size int64) (err error) {
	key := t.prefix + name
	if err := t.free(ctx, name); err != nil {
		return err
	}
	reply, err := t.do(ctx, "start upload of "+name, http.MethodPost, key, url.Values{"uploads": {""}}, nil, http.StatusOK)
	if err != nil {
		return err
	}
	var init initiateResult
	if err := xml.Unmarshal(reply, &init); err != nil || init.UploadID == "" {
		return fmt.Errorf("s3 start upload of %s: the reply gave no upload id", name)
	}
	id := init.UploadID
	defer func() {
		if err == nil {
			return
		}
		// Abort whatever happened, on a context of its own: the run's may be the thing that ended.
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), t.timeout)
		defer cancel()
		if _, aerr := t.do(actx, "abort upload of "+name, http.MethodDelete, key, url.Values{"uploadId": {id}}, nil, http.StatusNoContent, http.StatusOK); aerr != nil {
			err = errors.Join(err, aerr)
		}
	}()
	ps := int64(partSize)
	if (size+ps-1)/ps > maxParts {
		ps = ((size+maxParts-1)/maxParts + (1<<20 - 1)) &^ (1<<20 - 1)
	}
	buf := make([]byte, ps)
	var parts []completePart
	for sent, n := int64(0), 1; sent < size; n++ {
		m := min(ps, size-sent)
		if _, err := io.ReadFull(r, buf[:m]); err != nil {
			return fmt.Errorf("s3 put %s: the file ended before its %d bytes: %w", name, size, err)
		}
		etag, err := t.putPart(ctx, name, key, id, n, buf[:m])
		if err != nil {
			return err
		}
		parts = append(parts, completePart{PartNumber: n, ETag: etag})
		sent += m
	}
	if err := atEnd(r); err != nil {
		return fmt.Errorf("s3 put %s: %w", name, err)
	}
	body, err := xml.Marshal(completeUpload{Parts: parts})
	if err != nil {
		return err
	}
	q := url.Values{"uploadId": {id}}
	reply, err = t.doWith(ctx, "complete upload of "+name, http.MethodPost, key, q, body, map[string]string{"If-None-Match": "*"}, http.StatusOK)
	switch statusOf(err) {
	case http.StatusPreconditionFailed:
		return fmt.Errorf("s3 put %s: there is an object under the name already, and it is not replaced: %w", name, fs.ErrExist)
	case http.StatusNotImplemented:
		// The name was checked before the upload began (A-505).
		reply, err = t.do(ctx, "complete upload of "+name, http.MethodPost, key, q, body, http.StatusOK)
	}
	if err != nil {
		return err
	}
	// A completion can fail after its 200 has been sent: the error is then the reply's body.
	var e s3Error
	if xml.Unmarshal(reply, &e) == nil && e.Code != "" {
		return fmt.Errorf("s3 complete upload of %s: %s: %s", name, clean(e.Code), clean(e.Message))
	}
	return nil
}

// putPart sends one part, signed with its own hash, and gives its ETag. It may take as long as it
// needs while it moves.
func (t *s3Target) putPart(ctx context.Context, name, key, id string, n int, data []byte) (string, error) {
	what := fmt.Sprintf("put part %d of %s", n, name)
	sctx, touch, stop := stall(ctx, t.timeout)
	defer stop()
	req, err := t.request(sctx, http.MethodPut, key, url.Values{"partNumber": {fmt.Sprint(n)}, "uploadId": {id}}, data, nil)
	if err != nil {
		return "", fmt.Errorf("s3 %s: %w", what, err)
	}
	req.Body = io.NopCloser(&progress{r: bytes.NewReader(data), touch: touch})
	req.GetBody = nil
	resp, err := t.stream.Do(req)
	if err != nil {
		return "", fmt.Errorf("s3 %s: %w", what, stalledErr(sctx, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("s3 %s: %w", what, replyError(resp))
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	etag := resp.Header.Get("ETag")
	if etag == "" {
		return "", fmt.Errorf("s3 %s: the reply gave no ETag", what)
	}
	return etag, nil
}

func (t *s3Target) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	sctx, touch, stop := stall(ctx, t.timeout)
	req, err := t.request(sctx, http.MethodGet, t.prefix+name, nil, nil, nil)
	if err != nil {
		stop()
		return nil, fmt.Errorf("s3 get %s: %w", name, err)
	}
	resp, err := t.stream.Do(req)
	if err != nil {
		err = stalledErr(sctx, err)
		stop()
		return nil, fmt.Errorf("s3 get %s: %w", name, err)
	}
	if resp.StatusCode != http.StatusOK {
		err := replyError(resp)
		resp.Body.Close()
		stop()
		return nil, fmt.Errorf("s3 get %s: %w", name, err)
	}
	return &s3Reader{name: name, body: resp.Body, ctx: sctx, touch: touch, stop: stop}, nil
}

// s3Reader is an object's body as it comes; one that stops moving for the timeout ends with an error.
type s3Reader struct {
	name  string
	body  io.ReadCloser
	ctx   context.Context
	touch func()
	stop  func()
}

func (r *s3Reader) Read(p []byte) (int, error) {
	n, err := r.body.Read(p)
	if n > 0 {
		r.touch()
	}
	if err != nil && !errors.Is(err, io.EOF) {
		err = fmt.Errorf("s3 get %s: %w", r.name, stalledErr(r.ctx, err))
	}
	return n, err
}

func (r *s3Reader) Close() error {
	err := r.body.Close()
	r.stop()
	return err
}

func (t *s3Target) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	_, err := t.do(ctx, "delete "+name, http.MethodDelete, t.prefix+name, nil, nil, http.StatusNoContent, http.StatusOK)
	return err
}

type listResult struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		LastModified string `xml:"LastModified"`
	} `xml:"Contents"`
}

// maxReply is the most of a reply that is not a file's data the client holds: a listing page, the start or end
// of an upload. A page of a thousand keys is a few hundred kilobytes; a server, or anyone on the path of an
// http endpoint, could otherwise make the core hold hundreds of megabytes for each request.
const maxReply = 8 << 20

// maxListed is the most objects one listing holds, for the same reason: pages are bounded by maxPages, and a
// page by maxReply, but a hostile server could still fill both. A variable for the test.
var maxListed = 200000

// maxPages stops a server that keeps saying there's more from holding a backup run forever.
const maxPages = 10000

func (t *s3Target) List(ctx context.Context) ([]Object, error) {
	var out []Object
	token := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("s3 list: still more after %d pages", maxPages)
		}
		q := url.Values{"list-type": {"2"}, "prefix": {t.prefix}, "delimiter": {"/"}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		data, err := t.do(ctx, "list", http.MethodGet, "", q, nil, http.StatusOK)
		if err != nil {
			return nil, err
		}
		var res listResult
		if err := xml.Unmarshal(data, &res); err != nil {
			return nil, fmt.Errorf("s3 list: reply is not a listing: %w", err)
		}
		for _, c := range res.Contents {
			name, ok := strings.CutPrefix(c.Key, t.prefix)
			// Deeper keys should already be folded away by the delimiter; skip any a server
			// sends anyway.
			if !ok || strings.Contains(name, "/") || checkName(name) != nil {
				continue
			}
			mod, err := time.Parse(time.RFC3339, c.LastModified)
			if err != nil {
				return nil, fmt.Errorf("s3 list: %s: modified time %q: %w", c.Key, c.LastModified, err)
			}
			if len(out) >= maxListed {
				return nil, fmt.Errorf("s3 list: more than %d objects: the listing is not read", maxListed)
			}
			out = append(out, Object{Name: name, Size: c.Size, Modified: mod})
		}
		if !res.IsTruncated {
			return out, nil
		}
		if res.NextContinuationToken == "" || res.NextContinuationToken == token {
			return nil, errors.New("s3 list: the server says there's more but gave no new continuation token")
		}
		token = res.NextContinuationToken
	}
}

func (t *s3Target) Close() error {
	t.tr.CloseIdleConnections()
	return nil
}
