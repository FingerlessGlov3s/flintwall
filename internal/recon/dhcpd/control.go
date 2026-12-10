package dhcpd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Control talks to one Kea server over its control socket: one command per connection, a JSON
// answer back, as Kea's unix socket works.
type Control struct {
	Socket string
}

// Answer is Kea's reply to a command.
type Answer struct {
	Result    int             `json:"result"`
	Text      string          `json:"text"`
	Arguments json.RawMessage `json:"arguments"`
}

// ErrEmpty is Kea's "nothing found", result 3, which isn't a failure.
var ErrEmpty = errors.New("empty")

// Call sends a command and reads the answer. A result other than 0 or 3 is an error with Kea's text.
func (c Control) Call(ctx context.Context, command string, args any) (Answer, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return Answer{}, err
	}
	defer conn.Close()
	deadline := time.Now().Add(30 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn.SetDeadline(deadline)
	req := map[string]any{"command": command}
	if args != nil {
		req["arguments"] = args
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Answer{}, err
	}
	// Kea sends the whole answer and keeps the connection, so read until a complete JSON value
	// has arrived, not until the end.
	var buf bytes.Buffer
	var sc valueEnd
	chunk := make([]byte, 64<<10)
	limit := answerLimit(command)
	for {
		n, err := conn.Read(chunk)
		buf.Write(chunk[:n])
		// Kea's socket is Kea's to answer on, and Kea parses packets from every LAN: an answer
		// that never ends is refused at a bound by command.
		if int64(buf.Len()) > limit {
			return Answer{}, fmt.Errorf("%s: the answer is longer than %d bytes", command, limit)
		}
		// Validate only where a value could end, so a big answer is scanned once, not once per chunk
		// (A-980).
		if sc.feed(chunk[:n]) && json.Valid(bytes.TrimSpace(buf.Bytes())) {
			break
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return Answer{}, err
		}
	}
	var a Answer
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &a); err != nil {
		// Some commands answer with a list of one.
		var list []Answer
		if err2 := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &list); err2 != nil || len(list) == 0 {
			return Answer{}, fmt.Errorf("%s: unreadable answer: %v", command, err)
		}
		a = list[0]
	}
	switch a.Result {
	case 0:
		return a, nil
	case 3:
		return a, ErrEmpty
	}
	return a, fmt.Errorf("%s: %s", command, a.Text)
}

// Bounds on what is read from Kea's control socket: a few MiB for the small commands, and more for
// the two that return a whole config or a page of leases.
const (
	answerLimitSmall = 4 << 20
	answerLimitPage  = 64 << 20
)

// answerLimit is the most Call reads of an answer to a command.
func answerLimit(command string) int64 {
	switch command {
	case "config-get":
		return maxConfig + maxConfig/8
	case "lease4-get-page", "lease6-get-page", "lease4-get-all", "lease6-get-all":
		return answerLimitPage
	}
	return answerLimitSmall
}

// valueEnd follows the brackets of a JSON text as it arrives, so the reader knows when a whole
// value could have come in without parsing the buffer again after every chunk. It does not check
// the text: json.Valid still decides. It only says "not yet" while a bracket or a string is open.
type valueEnd struct {
	depth   int
	inStr   bool
	escaped bool
	seen    bool // something other than white space has arrived
}

// feed takes the next bytes and says whether the text so far could be a complete value: nothing
// is open and something has arrived.
func (v *valueEnd) feed(b []byte) bool {
	for _, c := range b {
		switch {
		case v.inStr:
			switch {
			case v.escaped:
				v.escaped = false
			case c == '\\':
				v.escaped = true
			case c == '"':
				v.inStr = false
			}
		case c == '"':
			v.inStr, v.seen = true, true
		case c == '{' || c == '[':
			v.depth++
			v.seen = true
		case c == '}' || c == ']':
			v.depth--
			v.seen = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		default:
			v.seen = true
		}
	}
	return v.seen && !v.inStr && v.depth <= 0
}

// Lease4 is a DHCPv4 lease as lease_cmds writes it.
type Lease4 struct {
	Address    string          `json:"ip-address"`
	HWAddress  string          `json:"hw-address,omitempty"`
	ClientID   string          `json:"client-id,omitempty"`
	Hostname   string          `json:"hostname,omitempty"`
	SubnetID   uint32          `json:"subnet-id"`
	ValidLft   int64           `json:"valid-lft"`
	CLTT       int64           `json:"cltt,omitempty"`
	State      int             `json:"state"`
	FQDNFwd    bool            `json:"fqdn-fwd,omitempty"`
	FQDNRev    bool            `json:"fqdn-rev,omitempty"`
	UserCtx    json.RawMessage `json:"user-context,omitempty"`
	PoolID     int             `json:"pool-id,omitempty"`
	Expire     int64           `json:"expire,omitempty"`
	ForceCreat bool            `json:"force-create,omitempty"`
}

// Lease6 is a DHCPv6 lease.
type Lease6 struct {
	Address    string          `json:"ip-address"`
	PrefixLen  int             `json:"prefix-len,omitempty"`
	Type       string          `json:"type"` // IA_NA or IA_PD
	DUID       string          `json:"duid"`
	IAID       uint32          `json:"iaid"`
	HWAddress  string          `json:"hw-address,omitempty"`
	Hostname   string          `json:"hostname,omitempty"`
	SubnetID   uint32          `json:"subnet-id"`
	PreferLft  int64           `json:"preferred-lft"`
	ValidLft   int64           `json:"valid-lft"`
	CLTT       int64           `json:"cltt,omitempty"`
	State      int             `json:"state"`
	UserCtx    json.RawMessage `json:"user-context,omitempty"`
	Expire     int64           `json:"expire,omitempty"`
	ForceCreat bool            `json:"force-create,omitempty"`
}

// LeasePage is how many leases one lease4-get-page or lease6-get-page asks for. A page is a
// bounded answer, so reading a big table no longer holds the whole of it as one document (A-1359).
const LeasePage = 2000

// maxLeasePages stops a paging loop that Kea never ends: 20 million leases at a page of 2,000.
const maxLeasePages = 10_000

// Leases4 reads every DHCPv4 lease Kea holds, a page at a time.
func (c Control) Leases4(ctx context.Context) ([]Lease4, error) {
	var out []Lease4
	err := c.Leases4Pages(ctx, LeasePage, func(p []Lease4) error { out = append(out, p...); return nil })
	return out, err
}

// Leases6 reads every DHCPv6 lease Kea holds, a page at a time.
func (c Control) Leases6(ctx context.Context) ([]Lease6, error) {
	var out []Lease6
	err := c.Leases6Pages(ctx, LeasePage, func(p []Lease6) error { out = append(out, p...); return nil })
	return out, err
}

// Leases4Pages reads the DHCPv4 leases with lease4-get-page, limit at a time, in address order, and
// gives each page to fn. A lease that changes while the pages are read is on a page once or not at
// all; the lease events that follow are what catch it.
func (c Control) Leases4Pages(ctx context.Context, limit int, fn func([]Lease4) error) error {
	return pageLeases(ctx, c, "lease4-get-page", limit, func(raw json.RawMessage) (int, string, error) {
		var body struct {
			Leases []Lease4 `json:"leases"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return 0, "", err
		}
		if len(body.Leases) == 0 {
			return 0, "", nil
		}
		return len(body.Leases), body.Leases[len(body.Leases)-1].Address, fn(body.Leases)
	})
}

// Leases6Pages is Leases4Pages for DHCPv6, with lease6-get-page.
func (c Control) Leases6Pages(ctx context.Context, limit int, fn func([]Lease6) error) error {
	return pageLeases(ctx, c, "lease6-get-page", limit, func(raw json.RawMessage) (int, string, error) {
		var body struct {
			Leases []Lease6 `json:"leases"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return 0, "", err
		}
		if len(body.Leases) == 0 {
			return 0, "", nil
		}
		return len(body.Leases), body.Leases[len(body.Leases)-1].Address, fn(body.Leases)
	})
}

// pageLeases asks for pages from "start", each from the last address of the one before, until Kea has
// none (result 3) or a short page. A page that ends where the one before did is an error, not a loop.
func pageLeases(ctx context.Context, c Control, command string, limit int, page func(json.RawMessage) (n int, last string, err error)) error {
	if limit <= 0 {
		limit = LeasePage
	}
	from, prev := "start", ""
	for i := 0; i < maxLeasePages; i++ {
		pc, cancel := context.WithTimeout(ctx, 10*time.Second)
		a, err := c.Call(pc, command, map[string]any{"from": from, "limit": limit})
		cancel()
		if errors.Is(err, ErrEmpty) {
			return nil
		}
		if err != nil {
			return err
		}
		n, last, err := page(a.Arguments)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if last == prev {
			return fmt.Errorf("%s: the page after %s ended where the one before it did", command, from)
		}
		if n < limit {
			return nil
		}
		from, prev = last, last
	}
	return fmt.Errorf("%s: more than %d pages", command, maxLeasePages)
}

// Lease6 reads one DHCPv6 lease from Kea's store, by its address (for a delegation, its prefix) and type.
func (c Control) Lease6(ctx context.Context, address, typ string) (Lease6, error) {
	a, err := c.Call(ctx, "lease6-get", map[string]any{"ip-address": address, "type": typ})
	if err != nil {
		return Lease6{}, err
	}
	var l Lease6
	err = json.Unmarshal(a.Arguments, &l)
	return l, err
}

// AddLease4 writes a lease into Kea's store, as a standby taking over writes its peer's (A-393).
func (c Control) AddLease4(ctx context.Context, l Lease4) error {
	l.ForceCreat = true
	_, err := c.Call(ctx, "lease4-add", l)
	return err
}

// AddLease6 writes a DHCPv6 lease into Kea's store.
func (c Control) AddLease6(ctx context.Context, l Lease6) error {
	l.ForceCreat = true
	_, err := c.Call(ctx, "lease6-add", l)
	return err
}

// Stats reads every statistic Kea keeps: each name's latest value.
func (c Control) Stats(ctx context.Context) (map[string]int64, error) {
	a, err := c.Call(ctx, "statistic-get-all", nil)
	if err != nil && !errors.Is(err, ErrEmpty) {
		return nil, err
	}
	raw := map[string][][]json.RawMessage{}
	if len(a.Arguments) > 0 {
		if err := json.Unmarshal(a.Arguments, &raw); err != nil {
			return nil, err
		}
	}
	out := map[string]int64{}
	for name, samples := range raw {
		if len(samples) == 0 || len(samples[0]) == 0 {
			continue
		}
		var n json.Number
		if json.Unmarshal(samples[0][0], &n) == nil {
			if v, err := n.Int64(); err == nil {
				out[name] = v
			} else if f, err := n.Float64(); err == nil {
				out[name] = int64(f)
			}
		}
	}
	return out, nil
}

// Status is what status-get says.
type Status struct {
	PID            int    `json:"pid"`
	Uptime         int64  `json:"uptime"`
	Reload         int64  `json:"reload"`
	MultiThreading bool   `json:"multi-threading-enabled"`
	ThreadPoolSize int    `json:"thread-pool-size"`
	QueueSize      int    `json:"packet-queue-size"`
	Sockets        Socket `json:"sockets"`
}

// Socket is status-get's socket state.
type Socket struct {
	Status string     `json:"status"`
	Errors []string   `json:"errors"`
	Other  []struct{} `json:"-"`
}

// Status reads status-get.
func (c Control) Status(ctx context.Context) (Status, error) {
	a, err := c.Call(ctx, "status-get", nil)
	if err != nil {
		return Status{}, err
	}
	var s Status
	err = json.Unmarshal(a.Arguments, &s)
	return s, err
}

// ConfigHash reads the hash of the config Kea runs.
func (c Control) ConfigHash(ctx context.Context) (string, error) {
	a, err := c.Call(ctx, "config-hash-get", nil)
	if err != nil {
		return "", err
	}
	var h struct {
		Hash string `json:"hash"`
	}
	err = json.Unmarshal(a.Arguments, &h)
	return h.Hash, err
}

// Config reads the config Kea runs, as it has it.
func (c Control) Config(ctx context.Context) (map[string]any, error) {
	a, err := c.Call(ctx, "config-get", nil)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	err = json.Unmarshal(a.Arguments, &m)
	return m, err
}
