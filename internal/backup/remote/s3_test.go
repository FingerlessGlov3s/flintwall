package remote

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAccess = "FLINTWALLTESTACCESS"
	testSecret = "flintwall/test+secret/0123456789abcdefghij"
	testBucket = "backups"
	testRegion = "eu-test-1"
)

// fakeS3 is a small S3 server for one bucket. It checks every request's signature itself, from the
// request as received and the secret key, without the client's signing code.
type fakeS3 struct {
	t        *testing.T
	pageSize int

	mu      sync.Mutex
	objects map[string][]byte
	mod     map[string]time.Time
	tokens  int      // continuation tokens received
	remotes []string // client addresses seen
	fail    *fakeFailure
	// noConditional makes the fake a store that refuses If-None-Match with 501, as one that
	// can't make a write conditional does. conditional and heads count what was asked.
	noConditional bool
	conditional   int
	heads         int
	// Multipart uploads in progress, by upload id; what was started, aborted and completed; the
	// biggest request body seen; a part number that fails; a GET that stops half way.
	uploads   map[string]*fakeUpload
	started   int
	aborted   int
	completed int
	maxBody   int
	failPart  int
	stallPart int // a part number answered with nothing until the client goes away
	slowGet   bool
	stallGet  bool
	beforeEnd func() // runs as a completion arrives, before it is checked
}

type fakeUpload struct {
	key   string
	parts map[int][]byte
}

type fakeFailure struct {
	status        int
	code, message string
}

func newFakeS3(t *testing.T) *fakeS3 {
	return &fakeS3{t: t, pageSize: 2, objects: map[string][]byte{}, mod: map[string]time.Time{}, uploads: map[string]*fakeUpload{}}
}

// listen starts the fake on a loopback address, skipping if the host has no such loopback.
func (f *fakeS3) listen(t *testing.T, addr string) *httptest.Server {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if strings.HasPrefix(addr, "[") {
			t.Skipf("no IPv6 loopback on this host (%v), so the IPv6 case can't run", err)
		}
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(f)
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeS3) writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>1</RequestId></Error>`, code, msg)
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.maxBody = max(f.maxBody, len(body))
	f.remotes = append(f.remotes, r.RemoteAddr)

	if err := verifySignature(r, body); err != nil {
		f.writeError(w, http.StatusForbidden, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided. "+err.Error())
		return
	}
	if f.fail != nil {
		fail := f.fail
		f.fail = nil
		f.writeError(w, fail.status, fail.code, fail.message)
		return
	}

	// Path-style is /bucket/key; virtual-host style puts the bucket in front of the host.
	p := r.URL.Path
	if strings.HasPrefix(r.Host, testBucket+".") {
		p = "/" + testBucket + p
	}
	rest, ok := strings.CutPrefix(p, "/"+testBucket)
	if !ok {
		f.writeError(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist")
		return
	}
	key := strings.TrimPrefix(rest, "/")

	q := r.URL.Query()
	switch {
	case r.Method == http.MethodPost && key != "" && q.Has("uploads"):
		f.started++
		id := fmt.Sprintf("upload-%d", f.started)
		f.uploads[id] = &fakeUpload{key: key, parts: map[int][]byte{}}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><InitiateMultipartUploadResult><Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, testBucket, key, id)
	case r.Method == http.MethodPut && key != "" && q.Has("uploadId"):
		u := f.uploads[q.Get("uploadId")]
		n, _ := strconv.Atoi(q.Get("partNumber"))
		if u == nil || u.key != key || n < 1 {
			f.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.")
			return
		}
		if n == f.stallPart {
			f.mu.Unlock()
			<-r.Context().Done()
			f.mu.Lock()
			return
		}
		if n == f.failPart {
			f.writeError(w, http.StatusInternalServerError, "InternalError", "We encountered an internal error.")
			return
		}
		u.parts[n] = body
		sum := sha256.Sum256(body)
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:16])+`"`)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && key != "" && q.Has("uploadId"):
		if f.beforeEnd != nil {
			f.beforeEnd()
			f.beforeEnd = nil
		}
		u := f.uploads[q.Get("uploadId")]
		if u == nil || u.key != key {
			f.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.")
			return
		}
		if inm := r.Header.Get("If-None-Match"); inm != "" {
			f.conditional++
			if f.noConditional {
				f.writeError(w, http.StatusNotImplemented, "NotImplemented", "A header you provided implies functionality that is not implemented.")
				return
			}
			if _, ok := f.objects[key]; ok {
				f.writeError(w, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
				return
			}
		}
		var c struct {
			Parts []struct {
				PartNumber int
				ETag       string
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(body, &c); err != nil || len(c.Parts) != len(u.parts) {
			f.writeError(w, http.StatusBadRequest, "InvalidPart", "One or more of the specified parts could not be found.")
			return
		}
		var all []byte
		for i, p := range c.Parts {
			sum := sha256.Sum256(u.parts[p.PartNumber])
			if p.PartNumber != i+1 || p.ETag != `"`+hex.EncodeToString(sum[:16])+`"` {
				f.writeError(w, http.StatusBadRequest, "InvalidPartOrder", "The list of parts was not in ascending order.")
				return
			}
			if i < len(c.Parts)-1 && len(u.parts[p.PartNumber]) < 5<<20 {
				f.writeError(w, http.StatusBadRequest, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed object size.")
				return
			}
			all = append(all, u.parts[p.PartNumber]...)
		}
		f.objects[key] = all
		f.mod[key] = time.Now().UTC().Truncate(time.Millisecond)
		delete(f.uploads, q.Get("uploadId"))
		f.completed++
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUploadResult><Key>%s</Key></CompleteMultipartUploadResult>`, key)
	case r.Method == http.MethodDelete && key != "" && q.Has("uploadId"):
		if _, ok := f.uploads[q.Get("uploadId")]; !ok {
			f.writeError(w, http.StatusNotFound, "NoSuchUpload", "The specified upload does not exist.")
			return
		}
		delete(f.uploads, q.Get("uploadId"))
		f.aborted++
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2":
		f.list(w, r.URL.Query())
	case r.Method == http.MethodPut && key != "":
		if r.Header.Get("Content-Length") == "" && r.ContentLength < 0 {
			f.writeError(w, http.StatusLengthRequired, "MissingContentLength", "You must provide the Content-Length HTTP header.")
			return
		}
		if inm := r.Header.Get("If-None-Match"); inm != "" {
			f.conditional++
			if f.noConditional {
				f.writeError(w, http.StatusNotImplemented, "NotImplemented", "A header you provided implies functionality that is not implemented.")
				return
			}
			if _, ok := f.objects[key]; ok && inm == "*" {
				f.writeError(w, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
				return
			}
		}
		f.objects[key] = body
		f.mod[key] = time.Now().UTC().Truncate(time.Millisecond)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodHead && key != "":
		f.heads++
		if _, ok := f.objects[key]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && key != "":
		data, ok := f.objects[key]
		if !ok {
			f.writeError(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		if f.slowGet {
			// The object in 64 KiB pieces, 50 ms apart.
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			f.mu.Unlock()
			for off := 0; off < len(data); off += 64 << 10 {
				w.Write(data[off:min(off+64<<10, len(data))])
				w.(http.Flusher).Flush()
				time.Sleep(50 * time.Millisecond)
			}
			f.mu.Lock()
			return
		}
		if f.stallGet {
			// Half the object, then nothing until the client goes away.
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Write(data[:len(data)/2])
			w.(http.Flusher).Flush()
			f.mu.Unlock()
			<-r.Context().Done()
			f.mu.Lock()
			return
		}
		w.Write(data)
	case r.Method == http.MethodDelete && key != "":
		delete(f.objects, key)
		delete(f.mod, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		f.writeError(w, http.StatusBadRequest, "InvalidRequest", "unexpected request")
	}
}

func (f *fakeS3) list(w http.ResponseWriter, q url.Values) {
	prefix, delim := q.Get("prefix"), q.Get("delimiter")
	start := ""
	if tok := q.Get("continuation-token"); tok != "" {
		f.tokens++
		b, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil {
			f.writeError(w, http.StatusBadRequest, "InvalidArgument", "The continuation token provided is incorrect")
			return
		}
		start = string(b)
	}
	var keys []string
	prefixes := map[string]bool{}
	for k := range f.objects {
		rest, ok := strings.CutPrefix(k, prefix)
		if !ok {
			continue
		}
		if i := strings.Index(rest, delim); delim != "" && i >= 0 {
			prefixes[prefix+rest[:i+1]] = true
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type content struct {
		Key          string
		Size         int
		LastModified string
	}
	type result struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		Name                  string
		Prefix                string
		KeyCount              int
		IsTruncated           bool
		NextContinuationToken string `xml:",omitempty"`
		Contents              []content
		CommonPrefixes        []struct{ Prefix string }
	}
	res := result{Name: testBucket, Prefix: prefix}
	for p := range prefixes {
		res.CommonPrefixes = append(res.CommonPrefixes, struct{ Prefix string }{p})
	}
	for _, k := range keys {
		if k <= start {
			continue
		}
		if len(res.Contents) == f.pageSize {
			res.IsTruncated = true
			res.NextContinuationToken = base64.RawURLEncoding.EncodeToString([]byte(res.Contents[len(res.Contents)-1].Key))
			break
		}
		res.Contents = append(res.Contents, content{k, len(f.objects[k]), f.mod[k].Format("2006-01-02T15:04:05.000Z")})
	}
	res.KeyCount = len(res.Contents)
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(res)
}

// verifySignature recomputes the request's signature from what arrived on the wire. It's written
// apart from the signer on purpose, so a canonicalisation bug in one isn't repeated in the other.
func verifySignature(r *http.Request, body []byte) error {
	auth := r.Header.Get("Authorization")
	rest, ok := strings.CutPrefix(auth, "AWS4-HMAC-SHA256 ")
	if !ok {
		return errors.New("no AWS4-HMAC-SHA256 authorization")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}
	cred := strings.Split(fields["Credential"], "/")
	if len(cred) != 5 || cred[0] != testAccess || cred[2] != testRegion || cred[3] != "s3" || cred[4] != "aws4_request" {
		return fmt.Errorf("bad credential scope %q", fields["Credential"])
	}
	stamp := r.Header.Get("X-Amz-Date")
	if len(stamp) != 16 || stamp[:8] != cred[1] {
		return fmt.Errorf("date %q doesn't match the scope", stamp)
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	sum := sha256.Sum256(body)
	if payload != hex.EncodeToString(sum[:]) {
		return errors.New("payload hash doesn't match the body")
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	need := map[string]bool{"host": false, "x-amz-date": false, "x-amz-content-sha256": false}
	for _, h := range signed {
		if _, ok := need[h]; ok {
			need[h] = true
		}
	}
	for h, ok := range need {
		if !ok {
			return fmt.Errorf("%s isn't signed", h)
		}
	}
	if !sort.StringsAreSorted(signed) {
		return errors.New("signed headers aren't sorted")
	}

	// The path as sent, decoded a segment at a time and encoded again.
	rawPath, rawQuery, _ := strings.Cut(r.RequestURI, "?")
	var segs []string
	for _, s := range strings.Split(rawPath, "/") {
		dec, err := url.PathUnescape(s)
		if err != nil {
			return err
		}
		segs = append(segs, testEscape(dec))
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return err
	}
	var pairs []string
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, testEscape(k)+"="+testEscape(v))
		}
	}
	sort.Strings(pairs)
	var hdrs strings.Builder
	for _, h := range signed {
		v := r.Header.Values(h)
		if h == "host" {
			v = []string{r.Host}
		}
		hdrs.WriteString(h + ":" + strings.Join(strings.Fields(strings.Join(v, ",")), " ") + "\n")
	}
	canonical := r.Method + "\n" + strings.Join(segs, "/") + "\n" + strings.Join(pairs, "&") + "\n" +
		hdrs.String() + "\n" + fields["SignedHeaders"] + "\n" + payload
	ch := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + strings.Join(cred[1:], "/") + "\n" + hex.EncodeToString(ch[:])
	mac := func(key []byte, s string) []byte {
		m := hmac.New(sha256.New, key)
		io.WriteString(m, s)
		return m.Sum(nil)
	}
	k := mac(mac(mac(mac([]byte("AWS4"+testSecret), cred[1]), cred[2]), "s3"), "aws4_request")
	want := mac(k, toSign)
	got, err := hex.DecodeString(fields["Signature"])
	if err != nil || !hmac.Equal(got, want) {
		return errors.New("signature mismatch")
	}
	return nil
}

// testEscape is RFC 3986 percent-encoding of everything but the unreserved characters, written
// separately from uriEncode.
func testEscape(s string) string {
	const keep = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
	var b strings.Builder
	for _, c := range []byte(s) {
		if strings.IndexByte(keep, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)|0x100, 16)[1:]))
		}
	}
	return b.String()
}

// loopbacks are the two address families every remote test runs on.
var loopbacks = []struct{ name, listen, local string }{
	{"IPv4", "127.0.0.1:0", "127.0.0.1"},
	{"IPv6", "[::1]:0", "::1"},
}

func s3Config(srv *httptest.Server, local string) S3Config {
	return S3Config{
		Endpoint:  srv.URL,
		Region:    testRegion,
		Bucket:    testBucket,
		Prefix:    "box1/",
		AccessKey: testAccess,
		SecretKey: testSecret,
		LocalAddr: netip.MustParseAddr(local),
		Timeout:   10 * time.Second,
	}
}

func TestS3(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			f := newFakeS3(t)
			srv := f.listen(t, lb.listen)
			ctx := context.Background()
			tg, err := NewS3(s3Config(srv, lb.local))
			if err != nil {
				t.Fatal(err)
			}
			defer tg.Close()

			// Names with spaces, '+', ':', '$' and non-ASCII, which signing gets wrong most often.
			files := map[string][]byte{
				"config-2026-11-06T10:00:00Z.tar.enc": []byte("first backup"),
				"with space+plus$(1).enc":             bytes.Repeat([]byte{0, 1, 2, 0xff}, 5000),
				"café.enc":                            []byte("third"),
				"empty.enc":                           {},
				"x.part":                              nil, // refused below; never stored
			}
			for name, data := range files {
				if name == "x.part" {
					continue
				}
				if err := PutBytes(ctx, tg, name, data); err != nil {
					t.Fatalf("put %q: %v", name, err)
				}
			}
			f.mu.Lock()
			if got := f.objects["box1/with space+plus$(1).enc"]; !bytes.Equal(got, files["with space+plus$(1).enc"]) {
				t.Errorf("stored object is %d bytes, want %d", len(got), len(files["with space+plus$(1).enc"]))
			}
			// Keys the listing must leave out: deeper, outside the prefix, and an SFTP leftover.
			f.objects["box1/deeper/old.enc"] = []byte("deep")
			f.objects["box2/other.enc"] = []byte("other")
			f.objects["box1/stale.part"] = []byte("partial")
			for _, k := range []string{"box1/deeper/old.enc", "box2/other.enc", "box1/stale.part"} {
				f.mod[k] = time.Now()
			}
			for _, a := range f.remotes {
				host, _, _ := net.SplitHostPort(a)
				if host != lb.local {
					t.Errorf("request came from %s, want the configured source %s", a, lb.local)
				}
			}
			f.mu.Unlock()

			objs, err := tg.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]Object{}
			for _, o := range objs {
				got[o.Name] = o
			}
			if len(got) != 4 {
				t.Errorf("listed %v, want the four files put", objs)
			}
			for name, data := range files {
				if name == "x.part" {
					continue
				}
				o, ok := got[name]
				if !ok {
					t.Errorf("%q not listed", name)
					continue
				}
				if o.Size != int64(len(data)) || time.Since(o.Modified) > time.Minute {
					t.Errorf("%q listed as %d bytes modified %v", name, o.Size, o.Modified)
				}
			}
			f.mu.Lock()
			tokens := f.tokens
			f.mu.Unlock()
			if tokens < 2 {
				t.Errorf("listing followed %d continuation tokens; with pages of 2 it needs at least 2", tokens)
			}

			for name, data := range files {
				if name == "x.part" {
					continue
				}
				back, err := GetBytes(ctx, tg, name, MaxSize)
				if err != nil {
					t.Fatalf("get %q: %v", name, err)
				}
				if !bytes.Equal(back, data) {
					t.Errorf("get %q: %d bytes back, want %d", name, len(back), len(data))
				}
			}

			if err := tg.Delete(ctx, "café.enc"); err != nil {
				t.Fatal(err)
			}
			_, err = GetBytes(ctx, tg, "café.enc", MaxSize)
			if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "NoSuchKey") {
				t.Errorf("get after delete: %v, want a NoSuchKey error matching fs.ErrNotExist", err)
			}
			if err := tg.Delete(ctx, "café.enc"); err != nil {
				t.Errorf("deleting a missing file: %v", err)
			}

			testBadNames(t, tg)
		})
	}
}

// testBadNames checks every operation refuses names that could reach outside the target, with a
// good name as the control.
func testBadNames(t *testing.T, tg Target) {
	t.Helper()
	ctx := context.Background()
	if err := PutBytes(ctx, tg, "good-name.tar.enc", []byte("ok")); err != nil {
		t.Fatalf("control: a good name was refused: %v", err)
	}
	for _, name := range []string{"", ".", "..", "../escape", "a/b", "/abs", `a\b`, "nul\x00byte", "line\nbreak", "x.part", strings.Repeat("a", 256)} {
		if err := PutBytes(ctx, tg, name, []byte("x")); err == nil {
			t.Errorf("put %q was accepted", name)
		}
		if _, err := GetBytes(ctx, tg, name, MaxSize); err == nil {
			t.Errorf("get %q was accepted", name)
		}
		if err := tg.Delete(ctx, name); err == nil {
			t.Errorf("delete %q was accepted", name)
		}
	}
	objs, err := tg.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objs {
		if checkName(o.Name) != nil {
			t.Errorf("listed a name that should have been refused: %q", o.Name)
		}
	}
}

func TestS3WrongSecretRefused(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			f := newFakeS3(t)
			srv := f.listen(t, lb.listen)
			ctx := context.Background()

			good, err := NewS3(s3Config(srv, lb.local))
			if err != nil {
				t.Fatal(err)
			}
			if err := PutBytes(ctx, good, "control.enc", []byte("x")); err != nil {
				t.Fatalf("control: the right key was refused: %v", err)
			}

			cfg := s3Config(srv, lb.local)
			cfg.SecretKey = "not/the+right/secret0000000000000000000"
			bad, err := NewS3(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = PutBytes(ctx, bad, "wrong.enc", []byte("x"))
			if err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
				t.Fatalf("wrong secret: %v, want SignatureDoesNotMatch", err)
			}
			if strings.Contains(err.Error(), cfg.SecretKey) || strings.Contains(err.Error(), "Signature=") {
				t.Errorf("error shows the secret or the signature: %v", err)
			}
			f.mu.Lock()
			_, stored := f.objects["box1/wrong.enc"]
			f.mu.Unlock()
			if stored {
				t.Error("an object was stored with the wrong secret")
			}
		})
	}
}

func TestS3ErrorSurfaced(t *testing.T) {
	f := newFakeS3(t)
	srv := f.listen(t, "127.0.0.1:0")
	tg, err := NewS3(s3Config(srv, "127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.mu.Lock()
	f.fail = &fakeFailure{http.StatusServiceUnavailable, "SlowDown", "Please reduce your request rate."}
	f.mu.Unlock()
	_, err = tg.List(ctx)
	if err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "SlowDown") ||
		!strings.Contains(err.Error(), "Please reduce your request rate.") {
		t.Fatalf("injected error came back as %v", err)
	}
	if errors.Is(err, fs.ErrNotExist) {
		t.Error("a 503 matches fs.ErrNotExist")
	}
	// Control: the next request, without the injected failure, works.
	if _, err := tg.List(ctx); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// TestS3NeverReplaces: a Put of a name that is there is refused and the object stays as it was, on
// a store that takes If-None-Match and on one that answers it with 501, where the key is checked
// first. The first Put of each name is the control.
func TestS3NeverReplaces(t *testing.T) {
	for _, noCond := range []bool{false, true} {
		t.Run(fmt.Sprintf("conditional=%v", !noCond), func(t *testing.T) {
			f := newFakeS3(t)
			f.noConditional = noCond
			srv := f.listen(t, "127.0.0.1:0")
			tg, err := NewS3(s3Config(srv, "127.0.0.1"))
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := PutBytes(ctx, tg, "a.fwbak", []byte("first")); err != nil {
				t.Fatalf("control: the first put: %v", err)
			}
			err = PutBytes(ctx, tg, "a.fwbak", []byte("second"))
			if !errors.Is(err, fs.ErrExist) {
				t.Errorf("a second put of the name: %v, want an error matching fs.ErrExist", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if got := string(f.objects["box1/a.fwbak"]); got != "first" {
				t.Errorf("the object holds %q after a refused put", got)
			}
			if f.conditional != 2 {
				t.Errorf("%d puts carried If-None-Match, want 2", f.conditional)
			}
			if noCond && f.heads != 2 || !noCond && f.heads != 0 {
				t.Errorf("%d HEAD requests", f.heads)
			}
		})
	}
}

// A source address that isn't on the host must make the connection fail, which shows LocalAddr is
// used at all; the loopback source in TestS3 is the control.
func TestS3LocalAddrUsed(t *testing.T) {
	for _, c := range []struct{ name, listen, local string }{
		{"IPv4", "127.0.0.1:0", "192.0.2.77"},
		{"IPv6", "[::1]:0", "2001:db8::77"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeS3(t)
			srv := f.listen(t, c.listen)
			tg, err := NewS3(s3Config(srv, c.local))
			if err != nil {
				t.Fatal(err)
			}
			if err := PutBytes(context.Background(), tg, "a.enc", []byte("x")); err == nil {
				t.Fatalf("connected from %s, an address this host doesn't have", c.local)
			}
		})
	}
}

// Virtual-host style puts the bucket in the host name. The name doesn't resolve, so the dial is
// pointed at the fake, which checks the Host header was signed as sent.
func TestS3VirtualHost(t *testing.T) {
	f := newFakeS3(t)
	srv := f.listen(t, "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	cfg := s3Config(srv, "127.0.0.1")
	cfg.Endpoint = "http://storage.example.net:" + port
	cfg.VirtualHost = true
	tg, err := NewS3(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	tr := tg.(*s3Target).tr
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		hosts = append(hosts, addr)
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	ctx := context.Background()
	if err := PutBytes(ctx, tg, "v.enc", []byte("virtual")); err != nil {
		t.Fatal(err)
	}
	if got, err := GetBytes(ctx, tg, "v.enc", MaxSize); err != nil || string(got) != "virtual" {
		t.Fatalf("get: %q, %v", got, err)
	}
	if objs, err := tg.List(ctx); err != nil || len(objs) != 1 {
		t.Fatalf("list: %v, %v", objs, err)
	}
	if len(hosts) == 0 || hosts[0] != testBucket+".storage.example.net:"+port {
		t.Errorf("dialled %v, want the bucket's own host name", hosts)
	}
}

func TestNewS3Refuses(t *testing.T) {
	good := S3Config{Endpoint: "https://198.51.100.10:9000", Bucket: "b", AccessKey: "a", SecretKey: "s"}
	if _, err := NewS3(good); err != nil {
		t.Fatalf("control: %v", err)
	}
	v6 := good
	v6.Endpoint = "https://[2001:db8::10]:9000"
	if _, err := NewS3(v6); err != nil {
		t.Fatalf("control, IPv6 endpoint: %v", err)
	}
	for name, mod := range map[string]func(*S3Config){
		"ftp endpoint":          func(c *S3Config) { c.Endpoint = "ftp://198.51.100.10" },
		"endpoint with path":    func(c *S3Config) { c.Endpoint = "https://198.51.100.10/bucket" },
		"endpoint with user":    func(c *S3Config) { c.Endpoint = "https://u:p@198.51.100.10" },
		"no bucket":             func(c *S3Config) { c.Bucket = "" },
		"bucket with slash":     func(c *S3Config) { c.Bucket = "a/b" },
		"prefix with slash":     func(c *S3Config) { c.Prefix = "/box1/" },
		"no secret":             func(c *S3Config) { c.SecretKey = "" },
		"no access key":         func(c *S3Config) { c.AccessKey = "" },
		"virtual host on IPv4":  func(c *S3Config) { c.VirtualHost = true },
		"virtual host on IPv6":  func(c *S3Config) { c.Endpoint = "https://[2001:db8::10]"; c.VirtualHost = true },
		"region with a slash":   func(c *S3Config) { c.Region = "a/b" },
		"prefix with a newline": func(c *S3Config) { c.Prefix = "a\nb" },
	} {
		c := good
		mod(&c)
		if _, err := NewS3(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A-3446: a reply that is not a file's data is held to a few megabytes, and a listing to a count of
// objects. A server that answers a listing with padding is refused at the bound; the control is a listing of
// a thousand keys, which is read. The count bound is checked with a lowered limit and its control at the
// limit.
func TestS3BoundsWhatItHolds(t *testing.T) {
	for _, lb := range loopbacks {
		t.Run(lb.name, func(t *testing.T) {
			var pad int
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>`)
				for i := 0; i < 1000; i++ {
					fmt.Fprintf(w, "<Contents><Key>box1/b%04d.enc</Key><Size>1</Size><LastModified>2026-11-06T10:00:00Z</LastModified></Contents>", i)
				}
				fmt.Fprint(w, "<!--"+strings.Repeat("x", pad)+"-->")
				fmt.Fprint(w, "</ListBucketResult>")
			})
			ln, err := net.Listen("tcp", lb.listen)
			if err != nil {
				t.Skipf("no loopback %s: %v", lb.name, err)
			}
			srv := httptest.NewUnstartedServer(mux)
			srv.Listener.Close()
			srv.Listener = ln
			srv.Start()
			defer srv.Close()
			tg, err := NewS3(s3Config(srv, lb.local))
			if err != nil {
				t.Fatal(err)
			}
			defer tg.Close()
			ctx := context.Background()
			got, err := tg.List(ctx)
			if err != nil || len(got) != 1000 {
				t.Fatalf("control: a listing of a thousand keys: %d, %v", len(got), err)
			}
			pad = maxReply + 1024
			if _, err := tg.List(ctx); err == nil || !strings.Contains(err.Error(), "larger than") {
				t.Errorf("a listing padded past the bound was read: %v", err)
			}
		})
	}
	f := newFakeS3(t)
	srv := f.listen(t, "127.0.0.1:0")
	tg, err := NewS3(s3Config(srv, "127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		f.objects["box1/"+n+".enc"] = []byte("x")
	}
	old := maxListed
	defer func() { maxListed = old }()
	maxListed = 5
	if got, err := tg.List(context.Background()); err != nil || len(got) != 5 {
		t.Fatalf("control: five objects at a bound of five: %d, %v", len(got), err)
	}
	maxListed = 4
	if _, err := tg.List(context.Background()); err == nil || !strings.Contains(err.Error(), "more than 4 objects") {
		t.Errorf("a listing past the count bound was read: %v", err)
	}
}
