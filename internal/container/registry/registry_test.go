package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/image"
)

var manifest = []byte(`{"schemaVersion":2,"mediaType":"` + image.OCIManifest + `","config":{"mediaType":"` + image.OCIConfig + `","digest":"sha256:00","size":1},"layers":[]}`)

// fake is a registry needing a bearer token from realm, issued for the right password only.
type fake struct {
	srv, realm *httptest.Server
	sawAuth    []string // Authorization headers the token realm saw
	limit      bool
	badDigest  bool
}

func newFake(t *testing.T, realmElsewhere bool) *fake {
	f := &fake{}
	tokenH := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.sawAuth = append(f.sawAuth, r.Header.Get("Authorization"))
		u, p, ok := r.BasicAuth()
		if !ok || u != "alice" || p != "right" || r.URL.Query().Get("scope") != "repository:apps/web:pull" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"token": "tok-1"})
	})
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	realmURL := f.srv.URL + "/token"
	if realmElsewhere {
		f.realm = httptest.NewTLSServer(tokenH)
		realmURL = f.realm.URL + "/token"
		t.Cleanup(f.realm.Close)
	} else {
		mux.Handle("/token", tokenH)
	}
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		if f.limit {
			w.Header().Set("RateLimit-Limit", "100;w=21600")
			w.Header().Set("RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+realmURL+`",service="registry.example.org",scope="repository:apps/web:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/apps/web/manifests/"):
			w.Header().Set("Content-Type", image.OCIManifest)
			if f.badDigest {
				w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("0", 64))
			}
			w.Write(manifest)
		case strings.HasPrefix(r.URL.Path, "/v2/apps/web/blobs/"):
			w.Write([]byte("blob-content"))
		case strings.HasPrefix(r.URL.Path, "/v2/apps/web/referrers/"):
			http.NotFound(w, r)
		case r.URL.Path == "/v2/":
		default:
			http.NotFound(w, r)
		}
	})
	t.Cleanup(f.srv.Close)
	return f
}

func client(f *fake, pass string, authHosts ...string) *Client {
	return &Client{Host: strings.TrimPrefix(f.srv.URL, "https://"), Username: "alice", Password: []byte(pass), AuthHosts: authHosts, HTTP: f.srv.Client()}
}

func TestBearerFlow(t *testing.T) {
	f := newFake(t, false)
	c := client(f, "right")
	b, mt, dg, err := c.Manifest(context.Background(), "apps/web", "1.0")
	if err != nil || mt != image.OCIManifest || dg != image.Digest(manifest) || !bytes.Equal(b, manifest) {
		t.Fatalf("%v %s %s", err, mt, dg)
	}
	if _, _, _, err := c.Manifest(context.Background(), "apps/web", dg); err != nil {
		t.Errorf("by digest: %v", err)
	}
	var buf bytes.Buffer
	if _, err := c.Blob(context.Background(), "apps/web", "sha256:00", &buf, 100); err != nil || buf.String() != "blob-content" {
		t.Errorf("blob: %v %q", err, buf.String())
	}
	if _, err := c.Blob(context.Background(), "apps/web", "sha256:00", &bytes.Buffer{}, 4); err == nil {
		t.Error("a blob over its limit was taken")
	}
	if ix, err := c.Referrers(context.Background(), "apps/web", dg); err != nil || len(ix.Manifests) != 0 {
		t.Errorf("no referrers API: %v", err)
	}
	if err := c.Check(context.Background()); err != nil {
		t.Errorf("check: %v", err)
	}
	if _, _, _, err := client(f, "wrong").Manifest(context.Background(), "apps/web", "1.0"); err == nil {
		t.Error("a wrong password got through")
	}
}

func TestDigestsAreChecked(t *testing.T) {
	f := newFake(t, false)
	c := client(f, "right")
	if _, _, _, err := c.Manifest(context.Background(), "apps/web", "sha256:"+strings.Repeat("1", 64)); err == nil {
		t.Error("a manifest that isn't the digest asked for was taken")
	}
	f.badDigest = true
	if _, _, _, err := c.Manifest(context.Background(), "apps/web", "1.0"); err == nil {
		t.Error("a Docker-Content-Digest that disagrees was taken")
	}
}

// The realm must be the registry's host or an auth-host, or no credentials are sent.
func TestRealmElsewhere(t *testing.T) {
	f := newFake(t, true)
	if _, _, _, err := client(f, "right").Manifest(context.Background(), "apps/web", "1.0"); err == nil || !strings.Contains(err.Error(), "auth-hosts") {
		t.Errorf("a realm elsewhere: %v", err)
	}
	if len(f.sawAuth) != 0 {
		t.Fatalf("credentials went to the realm: %v", f.sawAuth)
	}
	// The control: listed, it works.
	if _, _, _, err := client(f, "right", strings.TrimPrefix(f.realm.URL, "https://")).Manifest(context.Background(), "apps/web", "1.0"); err != nil {
		t.Errorf("a listed realm: %v", err)
	}
}

func TestPullLimit(t *testing.T) {
	f := newFake(t, false)
	f.limit = true
	c := client(f, "right")
	_, _, _, err := c.Manifest(context.Background(), "apps/web", "1.0")
	if !errors.Is(err, ErrLimit) || !strings.Contains(c.LastLimit, "ratelimit-remaining=0") {
		t.Errorf("%v, %q", err, c.LastLimit)
	}
}

func TestParseChallenge(t *testing.T) {
	k, p := parseChallenge(`Bearer realm="https://auth.example.org/token",service="registry.example.org",scope="repository:a/b:pull,push"`)
	if k != "bearer" || p["realm"] != "https://auth.example.org/token" || p["scope"] != "repository:a/b:pull,push" || p["service"] != "registry.example.org" {
		t.Errorf("%s %v", k, p)
	}
	if k, _ := parseChallenge(`Basic realm="x"`); k != "basic" {
		t.Error(k)
	}
}

func TestRealmMustBeHTTPS(t *testing.T) {
	c := &Client{Host: "registry.example.org"}
	if err := c.challenge(context.Background(), `Bearer realm="http://registry.example.org/token"`, ""); err == nil {
		t.Error("a plain http realm was taken")
	}
}
