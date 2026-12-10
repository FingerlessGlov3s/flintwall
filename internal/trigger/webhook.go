package trigger

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// Fields are what a webhook's body can name.
type Fields struct {
	Identity   string
	Trigger    string
	State      string
	Time       time.Time
	Conditions string
}

func (f Fields) values() map[string]string {
	return map[string]string{"identity": f.Identity, "trigger": f.Trigger, "state": f.State,
		"time": f.Time.UTC().Format(time.RFC3339), "conditions": f.Conditions}
}

// DefaultBody is the body when none is set: JSON of the fixed fields.
func DefaultBody(f Fields) string {
	b, _ := json.Marshal(f.values())
	return string(b)
}

// Body fills a template's placeholders, each escaped for the content type: JSON-escaped for JSON,
// form-encoded for a form, as they are otherwise. So a quote in a condition can't break a JSON
// body (audit: "Webhook body escaping"). An unknown placeholder is left as written.
func Body(template, contentType string, f Fields) string {
	if template == "" {
		return DefaultBody(f)
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	esc := func(s string) string { return s }
	switch {
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		esc = func(s string) string {
			b, _ := json.Marshal(s)
			return string(b[1 : len(b)-1])
		}
	case ct == "application/x-www-form-urlencoded":
		esc = url.QueryEscape
	}
	vals := f.values()
	var out strings.Builder
	for i := 0; i < len(template); {
		if template[i] == '{' {
			if j := strings.IndexByte(template[i:], '}'); j > 0 {
				if v, ok := vals[template[i+1:i+j]]; ok {
					out.WriteString(esc(v))
					i += j + 1
					continue
				}
			}
		}
		out.WriteByte(template[i])
		i++
	}
	return out.String()
}

// Header names a delivery carries.
const (
	HeaderDelivery  = "X-Flintwall-Delivery"
	HeaderSignature = "X-Flintwall-Signature"
	HeaderTimestamp = "X-Flintwall-Timestamp"
)

// Sign is the signature header's value: HMAC-SHA256 over the timestamp, a dot and the body, so a
// receiver with the secret can refuse a forged or replayed delivery (audit: "Webhook signing").
func Sign(secret []byte, ts time.Time, body string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(strconv.FormatInt(ts.Unix(), 10)))
	m.Write([]byte{'.'})
	m.Write([]byte(body))
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

// Verify is the receiver's side of Sign, for tests and for anyone writing one.
func Verify(secret []byte, tsHeader, sigHeader, body string, now time.Time, tolerance time.Duration) error {
	n, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		return errors.New("bad timestamp")
	}
	ts := time.Unix(n, 0)
	if d := now.Sub(ts); d > tolerance || d < -tolerance {
		return errors.New("timestamp outside the tolerance: a replay, or a clock off")
	}
	if !hmac.Equal([]byte(Sign(secret, ts, body)), []byte(sigHeader)) {
		return errors.New("signature doesn't match")
	}
	return nil
}

// Delivery is one webhook to send, with the id every retry carries, so a receiver can drop
// duplicates (audit: "Delivery identity").
type Delivery struct {
	ID       string            `json:"id"`
	Trigger  string            `json:"trigger"`
	Action   string            `json:"action"`
	URL      string            `json:"url"`
	Method   string            `json:"method"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body"`
	Created  time.Time         `json:"created"`
	Deadline time.Time         `json:"deadline"` // created + retry-for
	Attempts int               `json:"attempts"`
	Next     time.Time         `json:"next"`
	Last     string            `json:"last,omitempty"`
	// What the sender needs beyond the request. Secrets are kept as references into the secret
	// store, read only when sending, so the queue file on disk holds none.
	Timeout  time.Duration `json:"timeout,omitempty"`
	Insecure bool          `json:"insecure,omitempty"` // verify-tls=no
	// AllowLocal is the action's allow-local: the sender may connect to the box itself.
	AllowLocal bool   `json:"allow-local,omitempty"`
	AuthRef    string `json:"auth-ref,omitempty"`
	HMACRef    string `json:"hmac-ref,omitempty"`
}

// NewID makes a delivery id.
func NewID() string {
	var b [12]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Backoff is the wait after a failed attempt: 10 s doubling to 10 minutes.
func Backoff(attempts int) time.Duration {
	d := 10 * time.Second
	for i := 1; i < attempts && d < 10*time.Minute; i++ {
		d *= 2
	}
	return min(d, 10*time.Minute)
}

// Queue is the deliveries waiting, kept in a file on the state dataset so they survive a reboot
// and a core restart: the WAN being down is when a reboot happens (audit: "Queue across reboot").
// Order is kept per trigger and receiver: a trigger's next delivery to a URL waits for the one before it.
type Queue struct {
	mu      sync.Mutex
	path    string
	q       []Delivery
	broken  string
	dropped int
	// now reads the clock the saved times are put on (time.Now; a test steps it).
	now func() time.Time
}

// writeFile is how the queue is written: as every state file, so a crash leaves the old queue or
// the new. A test swaps it to crash.
var writeFile = store.WriteAtomic

// OpenQueue reads the queue file. A file that doesn't parse, as a power cut can leave one, doesn't
// stop the queue opening: the queue is optional, and the daemon builds it before it applies any
// config. The file is set aside under a .broken- name for someone to read, the queue starts empty,
// and Broken says what was lost, for an alarm.
func OpenQueue(path string) (*Queue, error) {
	q := &Queue{path: path}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// A temporary file from the write this replaced, or a crash, never held anything reported written.
	_ = os.Remove(path + ".tmp")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return q, nil
	}
	if err != nil {
		return nil, err
	}
	perr := json.Unmarshal(b, &q.q)
	if perr == nil {
		// A deadline and a next try read back are judged on the clock that does not step, as one made in this
		// process is: a wall clock stepped forward after the start must not end a delivery's time.
		now := time.Now()
		for i := range q.q {
			q.q[i].Deadline, q.q[i].Next = store.OnClock(now, q.q[i].Deadline), store.OnClock(now, q.q[i].Next)
		}
		return q, nil
	}
	q.q = nil
	aside, err := setAside(path)
	if err != nil {
		return nil, fmt.Errorf("webhook queue: %v, and it couldn't be set aside: %w", perr, err)
	}
	q.broken = fmt.Sprintf("the webhook queue %s didn't parse (%v, %d bytes), so it was set aside as %s and the queue started empty: the deliveries it held weren't sent",
		filepath.Base(path), perr, len(b), filepath.Base(aside))
	return q, nil
}

// setAside renames a file to a .broken- name that isn't taken, and syncs the directory.
func setAside(path string) (string, error) {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	for i := 0; i < 100; i++ {
		name := path + ".broken-" + stamp
		if i > 0 {
			name += "-" + strconv.Itoa(i)
		}
		if _, err := os.Lstat(name); err == nil {
			continue
		}
		if err := os.Rename(path, name); err != nil {
			return "", err
		}
		d, err := os.Open(filepath.Dir(path))
		if err != nil {
			return name, nil // renamed; the sync is best effort, as the next save syncs the directory
		}
		d.Sync()
		d.Close()
		return name, nil
	}
	return "", errors.New("no free name to set it aside under")
}

// Broken says why the queue file was set aside when it was opened, or is empty.
func (q *Queue) Broken() string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.broken
}

func (q *Queue) save() error {
	// A deadline and a next try are kept on the clock that does not step (OnClock reads them back so), and each is
	// saved as the wall clock reads now for that instant: a step of the wall clock while the core ran would
	// otherwise be written into the file and applied to every waiting delivery at the next restart, ending them
	// all when it went forward by more than retry-for.
	now := time.Now
	if q.now != nil {
		now = q.now
	}
	b, err := json.Marshal(store.AtWall(now(), q.q))
	if err != nil {
		return err
	}
	return writeFile(q.path, b, 0o600)
}

// Add queues a delivery. One that couldn't be saved isn't queued, in memory either: the caller
// reports it as not queued.
func (q *Queue) Add(d Delivery) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	before, dropped := q.q, q.dropped
	n := 0
	for _, x := range q.q {
		if x.Trigger == d.Trigger {
			n++
		}
	}
	q.q = slices.Clone(q.q)
	for ; n >= MaxPending; n-- {
		i := slices.IndexFunc(q.q, func(x Delivery) bool { return x.Trigger == d.Trigger })
		q.q = slices.Delete(q.q, i, i+1)
		q.dropped++
	}
	q.q = append(q.q, d)
	if err := q.save(); err != nil {
		q.q, q.dropped = before, dropped
		return err
	}
	return nil
}

// MaxPending is how many deliveries one trigger may have waiting. Past it the oldest of that trigger
// is dropped and counted, so a receiver that stays down for a day at the settings' limits does not
// grow the queue, and the file written whole on every change, without bound.
const MaxPending = 500

// Dropped counts the deliveries dropped for the bound since the queue opened.
func (q *Queue) Dropped() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}

// Due returns the deliveries to try now: per trigger and receiver, only the oldest, and only when its
// time has come. A receiver that is down holds back that receiver's later deliveries, so activate
// still goes before clear, and never another receiver's. Those past their deadline are dropped and returned as expired.
func (q *Queue) Due(now time.Time) (due, expired []Delivery, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	keep := q.q[:0:0]
	for _, d := range q.q {
		if !now.Before(d.Deadline) && d.Attempts > 0 {
			expired = append(expired, d)
			continue
		}
		keep = append(keep, d)
	}
	q.q = keep
	seen := map[[2]string]bool{}
	for _, d := range q.q {
		k := [2]string{d.Trigger, d.URL}
		if seen[k] {
			continue
		}
		seen[k] = true
		if !now.Before(d.Next) {
			due = append(due, d)
		}
	}
	if len(expired) > 0 {
		err = q.save()
	}
	return due, expired, err
}

// Done records an attempt: a success removes it, a failure schedules the next try.
func (q *Queue) Done(id string, ok bool, result string, now time.Time) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	i := slices.IndexFunc(q.q, func(d Delivery) bool { return d.ID == id })
	if i < 0 {
		return nil
	}
	if ok {
		q.q = slices.Delete(q.q, i, i+1)
	} else {
		q.q[i].Attempts++
		q.q[i].Last = result
		q.q[i].Next = now.Add(Backoff(q.q[i].Attempts))
	}
	return q.save()
}

// Pending counts a trigger's waiting deliveries, or all with an empty name.
func (q *Queue) Pending(trigger string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, d := range q.q {
		if trigger == "" || d.Trigger == trigger {
			n++
		}
	}
	return n
}

// PendingAction counts one action's waiting deliveries.
func (q *Queue) PendingAction(id string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, d := range q.q {
		if d.Action == id {
			n++
		}
	}
	return n
}
