package remote

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Signature Version 4, the request signing every S3-compatible server takes. Only header signing
// is done: the signature never goes in a URL, so it can't end up in an error or a log.

const (
	sigAlgorithm = "AWS4-HMAC-SHA256"
	// emptySHA256 is the SHA-256 of no bytes, the payload hash of a request without a body.
	emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

type signer struct {
	accessKey string
	secretKey string
	region    string
}

// sign adds the X-Amz-Date, X-Amz-Content-Sha256 and Authorization headers. Every header already
// on the request is signed, along with Host; headers the HTTP client adds later aren't.
func (s signer) sign(req *http.Request, payloadHash string, now time.Time) error {
	now = now.UTC()
	stamp := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	req.Header.Del("Authorization")
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonical, signed, err := canonicalRequest(req, payloadHash)
	if err != nil {
		return err
	}
	scope := day + "/" + s.region + "/s3/aws4_request"
	toSign := sigAlgorithm + "\n" + stamp + "\n" + scope + "\n" + sha256Hex([]byte(canonical))

	key := hmacSHA256([]byte("AWS4"+s.secretKey), day)
	key = hmacSHA256(key, s.region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, toSign))

	req.Header.Set("Authorization", sigAlgorithm+" Credential="+s.accessKey+"/"+scope+
		",SignedHeaders="+signed+",Signature="+sig)
	return nil
}

// canonicalRequest returns the canonical request and the signed header list.
func canonicalRequest(req *http.Request, payloadHash string) (string, string, error) {
	query, err := canonicalQuery(req.URL.RawQuery)
	if err != nil {
		return "", "", err
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	values := map[string]string{"host": host}
	for name, vs := range req.Header {
		n := strings.ToLower(name)
		if n == "authorization" {
			continue
		}
		values[n] = canonicalValue(strings.Join(vs, ","))
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(req.Method)
	b.WriteByte('\n')
	b.WriteString(canonicalURI(req.URL.Path))
	b.WriteByte('\n')
	b.WriteString(query)
	b.WriteByte('\n')
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte(':')
		b.WriteString(values[n])
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	signed := strings.Join(names, ";")
	b.WriteString(signed)
	b.WriteByte('\n')
	b.WriteString(payloadHash)
	return b.String(), signed, nil
}

// canonicalValue trims a header value and squeezes runs of spaces to one.
func canonicalValue(v string) string {
	return strings.Join(strings.Fields(v), " ")
}

// canonicalURI encodes each segment of a decoded path, keeping the slashes between them. S3 paths
// are encoded once and not normalised, so "a//b" stays as it is.
func canonicalURI(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s, true)
	}
	return strings.Join(segs, "/")
}

// canonicalQuery sorts the query's parameters by encoded name, then value.
func canonicalQuery(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return "", fmt.Errorf("query string: %w", err)
	}
	return encodeQuery(q), nil
}

// encodeQuery is the canonical form of a query, which is also what's sent, so the server reads
// the same parameters that were signed.
func encodeQuery(q url.Values) string {
	pairs := make([]string, 0, len(q))
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, uriEncode(k, true)+"="+uriEncode(v, true))
		}
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

// uriEncode percent-encodes every byte but the unreserved ones of RFC 3986, with upper-case hex.
// A slash is encoded only if slash is true.
func uriEncode(s string, slash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if unreserved(c) || (c == '/' && !slash) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&15])
	}
	return b.String()
}

func unreserved(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
