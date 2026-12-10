package api

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testLimits() limits {
	return limits{body: 300 * time.Millisecond, idle: 300 * time.Millisecond, perUser: 2, total: 3,
		owner: func(net.Conn) (int, bool) { return 1000, true }, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// listen serves h with lim on a unix socket and returns a dial function.
func listen(t *testing.T, h http.Handler, lim limits) func() net.Conn {
	t.Helper()
	dir, err := os.MkdirTemp("", "fw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { serveWith(ctx, l, h, lim); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return func() net.Conn {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
}

// closedWithin says whether the server closed c, with nothing more to read, inside d.
func closedWithin(c net.Conn, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, c)
	return err == nil
}

var readsBody = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil {
		http.Error(w, "body: "+err.Error(), http.StatusRequestTimeout)
		return
	}
	io.WriteString(w, "read "+string(rune('0'+n)))
})

// A client that sends its headers and then stalls on the body is cut off at the body
// deadline. Control: the same request with its whole body is answered.
func TestStalledBodyIsCutOff(t *testing.T) {
	dial := listen(t, readsBody, testLimits())

	c := dial()
	io.WriteString(c, "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")
	start := time.Now()
	if !closedWithin(c, 5*time.Second) {
		t.Fatal("a stalled body held the connection")
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("cut off after %v", time.Since(start))
	}

	c = dial()
	io.WriteString(c, "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "read 3" {
		t.Errorf("control: %d %q", resp.StatusCode, b)
	}
}

// Once the body is in, a route that holds the connection open is not cut off by the body
// deadline. Control for the test above: a long-lived response outlives the deadline.
func TestBodyDeadlineEndsWithTheBody(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		time.Sleep(900 * time.Millisecond) // three times the body deadline
		io.WriteString(w, "late")
	})
	dial := listen(t, h, testLimits())
	c := dial()
	io.WriteString(c, "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "late" {
		t.Errorf("the response was cut short: %q", b)
	}
}

// An idle keep-alive connection is closed. Control: one used again inside the limit isn't.
func TestIdleConnectionIsClosed(t *testing.T) {
	dial := listen(t, readsBody, testLimits())
	c := dial()
	br := bufio.NewReader(c)
	get := func() error {
		io.WriteString(c, "GET /x HTTP/1.1\r\nHost: a\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := get(); err != nil {
		t.Fatalf("control: a connection used inside the idle limit was closed: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.Peek(1); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("an idle connection stayed open: %v", err)
	}
}

// A user past the per-user cap is refused, another user is not, and a freed slot is reusable.
func TestConnectionCaps(t *testing.T) {
	lim := testLimits()
	lim.total = 4
	var omu sync.Mutex
	var order []int
	lim.owner = func(c net.Conn) (int, bool) { // accepted in the order the test dials
		omu.Lock()
		defer omu.Unlock()
		if len(order) == 0 {
			return 0, false
		}
		u := order[0]
		order = order[1:]
		return u, true
	}
	hold := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	})
	defer close(hold)
	dial := listen(t, h, lim)
	open := func(uid int) net.Conn {
		omu.Lock()
		order = append(order, uid)
		omu.Unlock()
		c := dial()
		io.WriteString(c, "GET /x HTTP/1.1\r\nHost: a\r\n\r\n")
		return c
	}
	answered := func(c net.Conn) bool {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := http.ReadResponse(bufio.NewReader(c), nil)
		return err == nil
	}
	a1, a2 := open(1000), open(1000)
	if !answered(a1) || !answered(a2) {
		t.Fatal("control: connections under the cap were refused")
	}
	if a3 := open(1000); answered(a3) {
		t.Error("a third connection from one user was served")
	}
	if b1 := open(2000); !answered(b1) {
		t.Error("control: another user was refused")
	}
	// The total: 3 are open (2 + 1); a 4th is allowed, a 5th is not.
	if b2 := open(2000); !answered(b2) {
		t.Error("control: a connection under the total was refused")
	}
	if c1 := open(3000); answered(c1) {
		t.Error("a connection past the total was served")
	}
	a1.Close()
	time.Sleep(100 * time.Millisecond)
	if a4 := open(1000); !answered(a4) {
		t.Error("a freed slot was not reusable")
	}
}
