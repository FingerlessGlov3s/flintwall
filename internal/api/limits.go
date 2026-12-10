package api

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// The API server's limits (A-1241). They are policy, constants rather than settings: the
// socket is local and its clients are the CLI, the console and addons, none of which comes near
// them. The shell, watch and relay routes are not bodies, so they are not held to the body deadline.
const (
	// bodyTimeout is how long a request has, from its headers, to send its whole body. The body is at
	// most maxBody on a local socket.
	bodyTimeout = 60 * time.Second
	// idleTimeout is how long a connection may sit with no request on it.
	idleTimeout = 2 * time.Minute
	// maxConnsPerUser and maxConns cap open connections. A CLI session uses a few (a watch, a
	// request, maybe a shell or a stream).
	maxConnsPerUser = 128
	maxConns        = 512
)

// limits are the server's, a struct so tests can shorten them.
type limits struct {
	body, idle     time.Duration
	perUser, total int
	owner          func(net.Conn) (int, bool)
	log            *slog.Logger
}

func defaultLimits() limits {
	return limits{body: bodyTimeout, idle: idleTimeout, perUser: maxConnsPerUser, total: maxConns, owner: connOwner, log: slog.Default()}
}

// withBodyDeadline gives a request with a body the time d, from when its headers were read, to send
// all of it. The deadline is cleared as soon as the body ends, so a route that holds the connection
// open afterwards (a watch, a relay) isn't cut off by it.
func withBodyDeadline(next http.Handler, d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody && d > 0 {
			rc := http.NewResponseController(w)
			if rc.SetReadDeadline(time.Now().Add(d)) == nil {
				r.Body = &deadlineBody{ReadCloser: r.Body, clear: func() { rc.SetReadDeadline(time.Time{}) }}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// deadlineBody clears the read deadline when the body has been read to its end. After any other error it stays expired, so the connection is not left waiting on the rest.
type deadlineBody struct {
	io.ReadCloser
	clear func()
	once  sync.Once
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.once.Do(b.clear)
	}
	return n, err
}

// limitListener refuses a connection, with a log line, when the box already has maxConns open or its
// user has perUser. A connection whose user can't be read counts under no user, to the total only.
type limitListener struct {
	net.Listener
	lim limits

	mu     sync.Mutex
	open   int
	byUser map[int]int
	warned time.Time
}

func newLimitListener(l net.Listener, lim limits) *limitListener {
	return &limitListener{Listener: l, lim: lim, byUser: map[int]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, known := l.lim.owner(c)
		l.mu.Lock()
		full := l.open >= l.lim.total || known && l.byUser[uid] >= l.lim.perUser
		if !full {
			l.open++
			if known {
				l.byUser[uid]++
			}
		}
		warn := full && time.Since(l.warned) > 10*time.Second
		if warn {
			l.warned = time.Now()
		}
		l.mu.Unlock()
		if full {
			if warn {
				l.lim.log.Warn("api: too many connections, one was closed", "uid", uid, "known", known, "open", l.openNow())
			}
			c.Close()
			continue
		}
		return &limitConn{Conn: c, l: l, uid: uid, known: known}, nil
	}
}

func (l *limitListener) openNow() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open
}

type limitConn struct {
	net.Conn
	l     *limitListener
	uid   int
	known bool
	once  sync.Once
}

func (c *limitConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.open--
		if c.known {
			c.l.byUser[c.uid]--
			if c.l.byUser[c.uid] <= 0 {
				delete(c.l.byUser, c.uid)
			}
		}
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}
