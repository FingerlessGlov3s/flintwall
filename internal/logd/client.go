package logd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// ErrUnreachable says logd isn't answering.
var ErrUnreachable = errors.New("flintwall-logd isn't answering")

// ErrReplyTooBig says logd's reply was longer than the core reads of one: logd answered, so it
// is not ErrUnreachable; the caller asked for more than fits, and a smaller limit is the way.
var ErrReplyTooBig = errors.New("flintwall-logd's reply is longer than the core reads of one")

// ReplyError is logd's answer to a request when it refused or failed it: logd is there and answered,
// which is not the same as ErrUnreachable. Reason is logd's own text.
type ReplyError struct{ Reason string }

func (e *ReplyError) Error() string { return e.Reason }

// Client is the core's end of the socket. Each call has a connection to itself while it runs, up to
// Pool at once, and a call waiting for one gives up when its context ends. A connection that breaks is
// made again.
type Client struct {
	Path    string
	Timeout time.Duration
	// Pool is how many calls may be running at once, each on a connection of its own. Zero is one.
	Pool int
	// ShareWait is how long a call at its user's share waits for one of that user's own calls to end
	// before it is refused with ErrShareBusy (A-3890). Zero waits until the caller's context ends.
	ShareWait time.Duration

	mu    sync.Mutex
	slots chan struct{}
	users map[string]*userSlots
	idle  []*clientConn
	next  uint64
}

// clientConn is one connection, with the last request's space used again by the next.
type clientConn struct {
	conn net.Conn
	r    *bufio.Reader
	wbuf []byte
}

// NewClient returns a client for the socket at path.
func NewClient(path string) *Client {
	return &Client{Path: path, Timeout: 10 * time.Second, ShareWait: DefaultShareWait}
}

// DefaultShareWait is how long a log read at its user's share waits for one of that user's own reads
// to finish before it is refused (A-3890).
const DefaultShareWait = 5 * time.Second

// ErrShareBusy says a log read was refused because its user already runs as many as their share of the
// pool allows and none finished in time. The error names the user; a caller answers "try again".
var ErrShareBusy = errors.New("too many log reads")

// ShareBusyError is ErrShareBusy with the user and the share named.
type ShareBusyError struct {
	User string
	Max  int
	Wait time.Duration
}

func (e *ShareBusyError) Error() string {
	return fmt.Sprintf("%s already has %d log reads running (each user may run %d at once) and none finished within %v: try again in a moment", e.User, e.Max, e.Max, e.Wait)
}

func (e *ShareBusyError) Is(target error) bool { return target == ErrShareBusy }

// Close lets go of the idle connections.
func (c *Client) Close() {
	c.mu.Lock()
	idle := c.idle
	c.idle = nil
	c.mu.Unlock()
	for _, cc := range idle {
		cc.conn.Close()
	}
}

// userKey is the context key of the user a call is made for.
type userKey struct{}

// WithUser says whose call a context carries, for the user's share of the pool (A-3770). The box's
// own work, and a context that names no one, is the user "system".
func WithUser(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, userKey{}, user)
}

// UserFrom reads the user a context was given, "system" when none.
func UserFrom(ctx context.Context) string {
	if u, _ := ctx.Value(userKey{}).(string); u != "" {
		return u
	}
	return "system"
}

// userSlots is one user's share of the pool, with how many calls hold or wait for it.
type userSlots struct {
	ch   chan struct{}
	refs int
}

// share is how many of the pool's slots one user may hold at once (A-3770): half, rounded down, and
// at least one, so a pool of four gives each user two and another user always has a slot left to
// take while no one holds more than their share. A pool of one gives the one slot to whoever is first.
func share(pool int) int { return max(1, pool/2) }

// acquire waits for the user's share and then for a free slot, and gives up when ctx ends: a
// request whose caller has gone does not take its turn. The user is read from ctx. The returned
// function gives the share back; the slot goes back in release.
func (c *Client) acquire(ctx context.Context) (*clientConn, func(), error) {
	user := UserFrom(ctx)
	c.mu.Lock()
	if c.slots == nil {
		c.slots = make(chan struct{}, max(1, c.Pool))
	}
	slots := c.slots
	if c.users == nil {
		c.users = map[string]*userSlots{}
	}
	us := c.users[user]
	if us == nil {
		us = &userSlots{ch: make(chan struct{}, share(cap(slots)))}
		c.users[user] = us
	}
	us.refs++
	c.mu.Unlock()
	giveShare := func() {
		<-us.ch
		c.dropUser(user, us)
	}
	select {
	case us.ch <- struct{}{}:
	default:
		// At the user's share: wait for one of their own calls to finish, and say so if it is given up.
		var busy <-chan time.Time
		if c.ShareWait > 0 {
			t := time.NewTimer(c.ShareWait)
			defer t.Stop()
			busy = t.C
		}
		select {
		case us.ch <- struct{}{}:
		case <-busy:
			c.dropUser(user, us)
			return nil, nil, &ShareBusyError{User: user, Max: cap(us.ch), Wait: c.ShareWait}
		case <-ctx.Done():
			c.dropUser(user, us)
			return nil, nil, fmt.Errorf("the log read was given up while it waited for %s's other log reads to finish (each user may run %d at once): %w", user, cap(us.ch), context.Cause(ctx))
		}
	}
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		giveShare()
		return nil, nil, fmt.Errorf("the log read was given up while it waited its turn: %w", context.Cause(ctx))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.idle); n > 0 {
		cc := c.idle[n-1]
		c.idle = c.idle[:n-1]
		return cc, giveShare, nil
	}
	return nil, giveShare, nil
}

// dropUser forgets a user's share when no call holds or waits for it.
func (c *Client) dropUser(user string, us *userSlots) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if us.refs--; us.refs == 0 && c.users[user] == us {
		delete(c.users, user)
	}
}

// release gives the slot back, with the connection if it is still good.
func (c *Client) release(cc *clientConn, broken bool) {
	c.mu.Lock()
	if cc != nil {
		if broken {
			cc.conn.Close()
		} else {
			c.idle = append(c.idle, cc)
		}
	}
	slots := c.slots
	c.mu.Unlock()
	<-slots
}

func (c *Client) call(ctx context.Context, req Request) (_ Reply, err error) {
	cc, giveShare, err := c.acquire(ctx)
	if err != nil {
		return Reply{}, err
	}
	broken := false
	defer func() { c.release(cc, broken); giveShare() }()
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if cc == nil {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "unix", c.Path)
		if err != nil {
			return Reply{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
		}
		cc = &clientConn{conn: conn, r: bufio.NewReaderSize(conn, 1<<20)}
	}
	c.mu.Lock()
	c.next++
	req.ID = c.next
	c.mu.Unlock()
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	cc.conn.SetDeadline(deadline)
	// A caller that goes ends the call at once, as Follow does (A-3770): closing the connection ends a
	// blocked read or write, the slot is freed, and the connection is not used again. stop says whether
	// the close ran, which is also whether the connection is still good.
	stop := context.AfterFunc(ctx, func() { cc.conn.Close() })
	defer func() {
		if !stop() {
			broken = true
		}
	}()
	defer func() {
		if err != nil && ctx.Err() != nil && !errors.As(err, new(*ReplyError)) {
			err = fmt.Errorf("the log read ended with its caller: %w", context.Cause(ctx))
		}
	}()
	b, err := marshalRequest(cc.wbuf, &req)
	if err != nil {
		return Reply{}, err
	}
	b = append(b, '\n')
	if cap(b) <= 4<<20 {
		cc.wbuf = b // used again by the next call: a batch of records is about 250 KB
	}
	if _, err := cc.conn.Write(b); err != nil {
		broken = true
		return Reply{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	for {
		bound := maxReplyLine
		if req.Op == "read" {
			bound = maxReadReply
		}
		line, err := readBoundedLine(cc.r, bound)
		if errors.Is(err, errLineTooLong) {
			broken = true
			return Reply{}, fmt.Errorf("%w: %v", ErrReplyTooBig, err)
		}
		if err != nil {
			broken = true
			return Reply{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
		}
		var rep Reply
		if err := json.Unmarshal(line, &rep); err != nil {
			broken = true
			return Reply{}, fmt.Errorf("%w: its reply isn't JSON: %v", ErrUnreachable, err)
		}
		if rep.ID != req.ID {
			if rep.ID == 0 && rep.Error != "" {
				// logd couldn't read the request, so it has no id to answer with, and it closes the
				// connection: this is the answer to the request just sent, with logd's reason.
				broken = true
				return rep, &ReplyError{rep.Error}
			}
			continue
		}
		if rep.Error != "" {
			return rep, &ReplyError{rep.Error}
		}
		return rep, nil
	}
}

// What a reply line may hold. Most replies are a few kilobytes; a read of the most entries logd
// serves is the large one. The worker runs with less privilege than the core: what it sends must not
// decide how much the core holds.
const (
	maxReplyLine = 16 << 20
	maxReadReply = 256 << 20
)

var errLineTooLong = errors.New("a reply line too long")

// readBoundedLine reads a line of at most max bytes (the newline included). A longer one is an error
// after reading no more than max, and the caller closes the connection.
func readBoundedLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > max {
			return nil, fmt.Errorf("%w: longer than %d bytes", errLineTooLong, max)
		}
		line = append(line, part...)
		switch err {
		case nil:
			return line, nil
		case bufio.ErrBufferFull:
			continue
		default:
			return nil, err
		}
	}
}

// Hello says which config logd is running, and whether the core gave it.
func (c *Client) Hello(ctx context.Context) (Reply, error) { return c.call(ctx, Request{Op: "hello"}) }

// GetConfig reads the config logd is running.
func (c *Client) GetConfig(ctx context.Context) (Config, error) {
	r, err := c.call(ctx, Request{Op: "get-config"})
	if err != nil {
		return Config{}, err
	}
	if r.Config == nil {
		return Config{}, errors.New("logd sent no config")
	}
	return *r.Config, nil
}

// SetConfig gives logd a config, which it keeps and applies, or refuses whole.
func (c *Client) SetConfig(ctx context.Context, cfg Config) (string, error) {
	r, err := c.call(ctx, Request{Op: "set-config", Config: &cfg})
	return r.Hash, err
}

// Submit sends the core's own entries. With durable, a nil error means they're on disk.
func (c *Client) Submit(ctx context.Context, es []Entry, durable bool) error {
	_, err := c.call(ctx, Request{Op: "submit", Entries: es, Durable: durable})
	return err
}

// Forward sends the core's entries to one action and no other, by no rule (A-1494). A nil error means
// logd took them for that action; an action that isn't there, or is disabled, is an error.
func (c *Client) Forward(ctx context.Context, action string, es []Entry, durable bool) error {
	_, err := c.call(ctx, Request{Op: "forward", Action: action, Entries: es, Durable: durable})
	return err
}

// Read reads entries, as the user the context names (WithUser): the pool's share is theirs, and so is their
// place in the order logd gives the disk search's turn in (A-4280).
func (c *Client) Read(ctx context.Context, f Filter) ([]Entry, error) {
	r, err := c.call(ctx, Request{Op: "read", Filter: &f, Asker: UserFrom(ctx)})
	return r.Entries, err
}

// Status reads logd's counters.
func (c *Client) Status(ctx context.Context) (Status, error) {
	r, err := c.call(ctx, Request{Op: "status"})
	if err != nil {
		return Status{}, err
	}
	if r.Status == nil {
		return Status{}, errors.New("logd sent no status")
	}
	return *r.Status, nil
}

// Act runs an action's test or clear.
func (c *Client) Act(ctx context.Context, action, verb string) error {
	_, err := c.call(ctx, Request{Op: "act", Action: action, Verb: verb})
	return err
}

// Follow reads entries as they come, on a connection of its own, until ctx ends or it breaks. lost is
// told when logd skipped some because this reader was slow.
func (c *Client) Follow(ctx context.Context, f Filter, each func(Entry), lost func(uint64)) error {
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer conn.Close()
	// Ends with the follow, not only with ctx: a watcher that follows again and again on one long
	// context must not leave a waiter behind each time.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	b, _ := json.Marshal(Request{ID: 1, Op: "follow", Filter: &f})
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		var r Reply
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return err
		}
		switch {
		case r.Error != "":
			return errors.New(r.Error)
		case r.Entry != nil:
			each(*r.Entry)
		case r.Lost > 0 && lost != nil:
			lost(r.Lost)
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return sc.Err()
}
