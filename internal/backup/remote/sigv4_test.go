package remote

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The S3 documentation's Signature Version 4 examples, with its example credentials. The expected
// signatures are the published ones, so the signer is checked against an answer it didn't make.
const (
	exampleAccess = "AKIAIOSFODNN7EXAMPLE"
	exampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	exampleHost   = "examplebucket.s3.amazonaws.com"
)

var exampleTime = time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

func TestSignerPublishedExamples(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		target  string
		headers map[string]string
		payload string
		signed  string
		sig     string
	}{
		{
			name:    "GetObject with a range",
			method:  "GET",
			target:  "/test.txt",
			headers: map[string]string{"Range": "bytes=0-9"},
			payload: emptySHA256,
			signed:  "host;range;x-amz-content-sha256;x-amz-date",
			sig:     "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
		{
			name:   "PutObject with a $ in the key",
			method: "PUT",
			target: "/test$file.text",
			headers: map[string]string{
				"Date":                "Fri, 24 May 2013 00:00:00 GMT",
				"X-Amz-Storage-Class": "REDUCED_REDUNDANCY",
			},
			payload: sha256Hex([]byte("Welcome to Amazon S3.")),
			signed:  "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
			sig:     "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
		},
		{
			name:    "GetBucketLifecycle, a query parameter with no value",
			method:  "GET",
			target:  "/?lifecycle",
			payload: emptySHA256,
			signed:  "host;x-amz-content-sha256;x-amz-date",
			sig:     "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		},
		{
			name:    "ListObjects, query parameters out of order",
			method:  "GET",
			target:  "/?prefix=J&max-keys=2",
			payload: emptySHA256,
			signed:  "host;x-amz-content-sha256;x-amz-date",
			sig:     "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
	}
	s := signer{accessKey: exampleAccess, secretKey: exampleSecret, region: "us-east-1"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req, err := http.NewRequest(c.method, "https://"+exampleHost+c.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range c.headers {
				req.Header.Set(k, v)
			}
			if err := s.sign(req, c.payload, exampleTime); err != nil {
				t.Fatal(err)
			}
			want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request," +
				"SignedHeaders=" + c.signed + ",Signature=" + c.sig
			if got := req.Header.Get("Authorization"); got != want {
				canonical, _, _ := canonicalRequest(req, c.payload)
				t.Errorf("Authorization:\n got %s\nwant %s\ncanonical request:\n%s", got, want, canonical)
			}
		})
	}
}

// The published canonical request for the GetObject example, so a mismatch above can be traced to
// the canonical form or to the key derivation.
func TestCanonicalRequestPublishedExample(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://"+exampleHost+"/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	req.Header.Set("X-Amz-Date", "20130524T000000Z")
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	got, _, err := canonicalRequest(req, emptySHA256)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"GET",
		"/test.txt",
		"",
		"host:examplebucket.s3.amazonaws.com",
		"range:bytes=0-9",
		"x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"x-amz-date:20130524T000000Z",
		"",
		"host;range;x-amz-content-sha256;x-amz-date",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}, "\n")
	if got != want {
		t.Errorf("canonical request:\n%s\nwant:\n%s", got, want)
	}
	if h := sha256Hex([]byte(got)); h != "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972" {
		t.Errorf("canonical request hash %s", h)
	}
}

// A changed secret must change the signature, or the published-example test could pass a signer
// that ignored the key.
func TestSignerUsesSecret(t *testing.T) {
	sigFor := func(secret string) string {
		req, _ := http.NewRequest("GET", "https://"+exampleHost+"/test.txt", nil)
		_ = signer{accessKey: exampleAccess, secretKey: secret, region: "us-east-1"}.sign(req, emptySHA256, exampleTime)
		return req.Header.Get("Authorization")
	}
	if sigFor(exampleSecret) == sigFor(exampleSecret+"x") {
		t.Fatal("signature doesn't depend on the secret key")
	}
}

func TestURIEncode(t *testing.T) {
	cases := map[string]string{
		"abcXYZ019-_.~":   "abcXYZ019-_.~",
		"a b+c":           "a%20b%2Bc",
		"$&=?#%":          "%24%26%3D%3F%23%25",
		"café":            "caf%C3%A9",
		"a/b":             "a%2Fb",
		"2026-11-06T10:0": "2026-11-06T10%3A0",
	}
	for in, want := range cases {
		if got := uriEncode(in, true); got != want {
			t.Errorf("uriEncode(%q) = %q, want %q", in, got, want)
		}
	}
	if got := canonicalURI("/bucket/box 1//a+b"); got != "/bucket/box%201//a%2Bb" {
		t.Errorf("canonicalURI kept or normalised wrongly: %q", got)
	}
}
