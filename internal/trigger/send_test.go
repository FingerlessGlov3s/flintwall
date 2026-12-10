package trigger

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// With no flintwall-notify user nothing is run, and the delivery waits; the control is a send that
// does go out from this process.
func TestNoNotifyUserSendsNothing(t *testing.T) {
	got := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got++ }))
	defer srv.Close()
	req := Request{URL: srv.URL, Method: http.MethodPost, Body: "{}", Timeout: 5 * time.Second, AllowLocal: true}
	if res := (Helper{Path: "fw-notify-that-isnt-there"}).Send(context.Background(), req); res.OK() || res.Error != ErrNoNotifyUser.Error() {
		t.Fatalf("a send with no user: %+v", res)
	}
	if res := (InProcess{}).Send(context.Background(), req); !res.OK() || got != 1 {
		t.Fatalf("the control: %+v, %d", res, got)
	}
}

// A redirect isn't followed, so a webhook goes only where its URL says.
func TestRedirectNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	res := Do(context.Background(), Request{URL: srv.URL, Method: http.MethodPost, Timeout: 5 * time.Second})
	if res.OK() || hit {
		t.Fatalf("a redirect was followed: %+v %v", res, hit)
	}
}

// A webhook to the box itself is refused unless the action allows it, in both families, whatever the URL
// names (A-3600). The allow-local request is the positive control: the same receiver is reached.
func TestDoAllowLocal(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		l, err := net.Listen("tcp", host+":0")
		if err != nil {
			t.Logf("%s: %v (skipped)", host, err)
			continue
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
		go srv.Serve(l)
		url := "http://" + l.Addr().String() + "/"
		res := Do(context.Background(), Request{URL: url, Method: "POST", Timeout: 2 * time.Second})
		if res.OK() || !strings.Contains(res.Error, "allow-local") {
			t.Errorf("%s without allow-local: %+v, want a refusal naming allow-local", host, res)
		}
		res = Do(context.Background(), Request{URL: url, Method: "POST", Timeout: 2 * time.Second, AllowLocal: true})
		if !res.OK() {
			t.Errorf("%s with allow-local: %+v, want delivered", host, res)
		}
		srv.Close()
	}
}
