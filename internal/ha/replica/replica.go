package replica

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// Local is what this box says about itself in each heartbeat. The HA subsystem fills it.
type Local struct {
	Role              string
	Priority          int
	Maintenance       bool
	Checks            map[string]role.CheckState
	LastCheckFailover time.Time
	Versions          map[string]string // keepalived, conntrackd
	LinkLocals        []string          // this box's link-local addresses on VRRP interfaces, for the peer's vrrp rows
	Addrs4            []string          // and its IPv4 addresses there, which IPv4 adverts come from
	// Instances are this box's VRRP instances by name: "IPv<family> vrid <n> priority <p>", for the
	// checks at connect (E-HA-20, W-HA-20).
	Instances map[string]string
	// RouterIDs are the router ids this box's active-only BGP peers use here, by peer name, for
	// W-HA-9 at connect.
	RouterIDs map[string]string
	// Freeze is update-pair's commit freeze on this box, who started it and where it is, or empty:
	// the peer refuses commits too while it's set (A-654).
	Freeze string
	// Health is this box's alarm summary, sent in each heartbeat (A-1506).
	Health role.PeerHealth
	// Running is the release this box runs, and UpdateState what its update is doing, for the peer's
	// update-pair to read.
	Running, UpdateState string
	// ActiveOnlyBusy says an active-only entry (a container) of this box is still running or stopping.
	ActiveOnlyBusy bool
	// NotReady is why this box is not ready to take over, or empty: its connection-state copy has only
	// just started, or its config is not the peer's. The peer's planned failover waits for it (A-3018).
	NotReady string
}

// Source is this box's config: what's running, and whether it's settled. A commit in safe mode or
// waiting for its confirm isn't, and nothing replicates until it is (settings/ha.md).
type Source interface {
	Running() (int, *schema.Config)
	Settled() bool
}

// Applier applies what the primary sent, on the secondary.
type Applier interface {
	Apply(ctx context.Context, shared *schema.Config, author, message string) error
}

// IDSource is a Source that has identity numbers to send with its tree, and IDAdopter an Applier
// that takes them before it applies the tree.
type IDSource interface {
	AllocatedIDs() map[schema.PoolName]map[string]uint32
}

type IDAdopter interface {
	AdoptIDs(ctx context.Context, ids map[schema.PoolName]map[string]uint32) error
}

// Secrets reads and stores secret values by reference. A secret travels inside the pair's TLS, and
// the receiver stores it under its own master key: no pair key is at rest anywhere.
type Secrets interface {
	Get(ref string) ([]byte, error)
	PutAt(ref string, plain []byte) error
}

// Enrolments is the users' TOTP enrolments, which are not config. Each box's hash of them travels in its
// heartbeat, and a box whose hash differs from the peer's sends its set; the receiver merges by the
// newer change per user.
type Enrolments interface {
	EnrolmentHash() (string, error)
	EnrolmentSync() (data []byte, hash string, err error)
	MergeEnrolments(ctx context.Context, data []byte) (int, error)
}

// Options say how to run.
type Options struct {
	Dir      string
	Registry *schema.Registry
	Identity *Identity
	// Keys holds the pair certificates' keys, Identity's and a renewal's (A-789).
	Keys KeyStore
	// Settings reads the sync link's settings from the running config; Listen and Peer are empty
	// when HA is off.
	Source  Source
	Applier Applier
	Secrets Secrets
	// Enrolments, when set, replicates the users' TOTP enrolments (SECUSER-12).
	Enrolments Enrolments
	Local      func() Local
	Now        func() time.Time
	Log        *slog.Logger
	// Schema is the schema version this box reads, for tests; 0 is the build's.
	Schema int
	// Updater is the peer's side of update-pair. Nil takes no update files or requests.
	Updater PeerUpdater
	// Dial and Listen replace the network in tests.
	Dial   func(ctx context.Context, addr string) (net.Conn, error)
	Listen func(addr string) (net.Listener, error)
}

// ErrNewerSchema is E-HA-52: a config from a newer schema than this box reads.
const ErrNewerSchema = "E-HA-52"

func errNewerSchema(theirs, ours int, who string) error {
	return fmt.Errorf("%s: %s's config is schema %d and this box reads %d: update this box, or revert %s", ErrNewerSchema, who, theirs, ours, who)
}

// schemaVersion is the schema this replicator reads: the build's, or the one a test gave.
func (r *Replicator) schemaVersion() int {
	if r.o.Schema > 0 {
		return r.o.Schema
	}
	return schema.Version
}

// Msg is one line on the wire, JSON. Each side sends on the connection it dialled and reads on the
// one it accepted, so each direction is one stream.
type Msg struct {
	Type string `json:"type"` // hello, commit, ack

	// hello
	Role              string                     `json:"role,omitempty"`
	ConfigRole        string                     `json:"config-role,omitempty"`
	Priority          int                        `json:"priority,omitempty"`
	Maintenance       bool                       `json:"maintenance,omitempty"`
	Checks            map[string]role.CheckState `json:"checks,omitempty"`
	LastCheckFailover time.Time                  `json:"last-check-failover,omitempty"`
	Time              time.Time                  `json:"time,omitempty"`
	Epoch             int                        `json:"epoch"`
	Seq               int                        `json:"seq"`
	Hash              string                     `json:"hash,omitempty"`
	// Applied is the primary's hash of the tree this secondary last applied, as the primary sent it,
	// while this box's own shared tree is still the one that apply made. The hash of a box's own tree
	// carries its schema version, so two boxes on different versions never share one: this is what the
	// primary compares instead (A-4091).
	Applied        string            `json:"applied,omitempty"`
	Schema         int               `json:"schema,omitempty"`
	Versions       map[string]string `json:"versions,omitempty"`
	LinkLocals     []string          `json:"link-locals,omitempty"`
	Addrs4         []string          `json:"addrs4,omitempty"`
	Instances      map[string]string `json:"instances,omitempty"`
	RouterIDs      map[string]string `json:"router-ids,omitempty"`
	Blocked        string            `json:"blocked,omitempty"`
	Freeze         string            `json:"freeze,omitempty"`
	Health         *role.PeerHealth  `json:"health,omitempty"`
	ActiveOnlyBusy bool              `json:"active-only-busy,omitempty"`
	NotReady       string            `json:"not-ready,omitempty"`
	Rules          string            `json:"rules,omitempty"`
	Next           string            `json:"next,omitempty"`        // this box's renewed certificate, to be pinned
	PinnedNext     string            `json:"pinned-next,omitempty"` // the peer's renewed certificate, pinned here

	// commit
	Shared json.RawMessage `json:"shared,omitempty"`
	// IDs are the primary's identity numbers for the shared tree's rows: marks, tables and zones
	// have to mean the same on both boxes, as synced connections carry them.
	IDs     map[schema.PoolName]map[string]uint32 `json:"ids,omitempty"`
	Secrets map[string][]byte                     `json:"secrets,omitempty"`
	// Retired is the set of API token secrets that were rotated or revoked, merged by union on the peer
	// so it retires the same ones (A-1492).
	Retired map[string]string `json:"retired,omitempty"`
	// TOTPHash is, in a hello, the hash of this box's TOTP enrolments; TOTP is, in a "totp", the set.
	TOTPHash string          `json:"totp-hash,omitempty"`
	TOTP     json.RawMessage `json:"totp,omitempty"`
	Author   string          `json:"author,omitempty"`
	Message  string          `json:"message,omitempty"`

	// ack
	OK    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`

	// runtime and runtime-ack: the second stream (stage 11)
	Entries []Entry  `json:"entries,omitempty"`
	Acks    []string `json:"acks,omitempty"`
	// UpdateAcks are the acknowledgements update-pair carries to the peer's install (update-install).
	UpdateAcks []string `json:"update-acks,omitempty"`

	// update-install and update-revert, and their acks (the ack carries the request's Seq and, for an
	// install, the preflight Rows)
	Name    string   `json:"name,omitempty"`
	Digest  string   `json:"digest,omitempty"`
	Version string   `json:"version,omitempty"`
	Rows    []string `json:"rows,omitempty"`

	// hello: the release this box runs and its update state, for update-pair
	Running     string `json:"running,omitempty"`
	UpdateState string `json:"update-state,omitempty"`
}

// state survives a restart, on the state dataset.
type state struct {
	Epoch int `json:"epoch"`
	Seq   int `json:"seq"` // the primary's revision last applied here, or sent from here
}

// Replicator runs the pair's channel.
type Replicator struct {
	o   Options
	upd updateWaiters

	mu sync.Mutex
	// epochA mirrors st.Epoch for the runtime stream, which reads it holding its own lock: taking mu there
	// is the opposite order to Status. Every change of st.Epoch stores it.
	epochA   atomic.Int64
	st       state
	peer     Msg
	peerAt   time.Time
	peerFrom string
	sentHash string
	// appliedFrom is the sender's hash of the tree this box last applied, and appliedOwn this box's own
	// hash of its tree just after (A-4091). Memory only: after a restart the sender's tree is sent once
	// more and applies as no change.
	appliedFrom, appliedOwn string
	// agreedSeq is the peer's config sequence when update-pair's precheck found the pair in sync with the
	// peer the config primary, or -1 (A-4091).
	agreedSeq int
	agreed    bool
	sentAt    time.Time
	// totpSent is the pair of hashes (this box's, the peer's) the enrolments were last sent for, and when;
	// totpErr is why the last merge of the peer's failed.
	totpSent   string
	totpSentAt time.Time
	totpErr    string
	acked      Msg
	blocked    string
	diverged   string
	conflict   string
	// localInstances are this box's, as the last heartbeat said: Status can't ask, as it runs under
	// the HA subsystem's lock, which Local takes.
	localInstances map[string]string
	localRIDs      map[string]string
	out            chan Msg
	dropped        atomic.Int64
	// The pair certificate in use, a renewed one waiting for the peer to pin it, the peer's renewed
	// one pinned here, and a count of switches, which ends a connection made with the old (rotate.go).
	id       *Identity
	next     *Identity
	peerNext string
	// peerNextFrom is the configured peer-certificate the rotation was announced against.
	peerNextFrom string
	// Work the reader hands off, so that heartbeats are always read (S-11). The runtime
	// stream's entries go to one worker through a bounded queue; a commit goes to another through a
	// slot that holds the newest only (a commit is a whole tree). applyMu keeps applies one at a time,
	// whichever connection brought them (S-7).
	rtq       chan []Entry
	commitMu  sync.Mutex
	commitMsg *Msg
	commitSig chan struct{}
	workers   sync.Once
	runCtx    context.Context
	applyMu   sync.Mutex
	// stateErr is why replica.json couldn't be read or written; applies are refused while it is set
	// (S-7) and status says so.
	stateErr string
	idGen    int
	// peerCertEnd is when the peer's certificate, from the last handshake, ends.
	peerCertEnd time.Time
	// Runtime is the runtime stream. Its sinks are registered by the HA subsystem's adapters.
	Runtime *Runtime

	// Limits on the listener's connections (A-1110). Fields so that tests can shorten them.
	hsTimeout   time.Duration // a connection must finish its TLS handshake within this
	idleTimeout time.Duration // and then send something at least this often
	// wait pauses between retries of a failed listen or accept; poll is how often Run re-reads the
	// settings.
	wait func(ctx context.Context, d time.Duration)
	poll time.Duration
	// onStart is called by Run each time it starts the listener and dialler, for tests.
	onStart func(settings)
}

// The listener's limits (A-1110). Heartbeats arrive every second, so the idle limit is generous; a
// pair needs one connection each way, and a few more cover a peer that reconnects before the old
// connection is noticed dead.
const (
	handshakeTimeout = 10 * time.Second
	idleTimeout      = 10 * time.Second
	maxAccepted      = 4
	retryMin         = time.Second
	retryMax         = 30 * time.Second
)

// New returns a replicator.
func New(o Options) *Replicator {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Dial == nil {
		o.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	if o.Listen == nil {
		o.Listen = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
	}
	r := &Replicator{o: o, out: make(chan Msg, 16), id: o.Identity, rtq: make(chan []Entry, runtimeQueue), commitSig: make(chan struct{}, 1),
		hsTimeout: handshakeTimeout, idleTimeout: idleTimeout, wait: sleep, poll: time.Second}
	r.loadRotation()
	r.Runtime = NewRuntime(func() int { return int(r.epochA.Load()) }, o.Now)
	// A state file that is there and can't be read is not "new": the epoch is the fence against a replaced
	// primary, so an unreadable one stops applies until resync-config, and says so (S-7).
	if data, err := os.ReadFile(r.statePath()); err == nil {
		if err := json.Unmarshal(data, &r.st); err != nil {
			r.st = state{}
			r.stateErr = "the replication state file can't be read (" + err.Error() + ")"
		}
	} else if !os.IsNotExist(err) {
		r.stateErr = "the replication state file can't be read (" + err.Error() + ")"
	}
	r.epochA.Store(int64(r.st.Epoch))
	return r
}

func (r *Replicator) statePath() string { return filepath.Join(r.o.Dir, "replica.json") }

// save writes the replication state. A failure is returned and kept in stateErr, so that status and
// the apply that wanted it to hold say so (S-7).
func (r *Replicator) save() error {
	data, _ := json.Marshal(r.st)
	err := os.MkdirAll(r.o.Dir, 0o700)
	tmp := r.statePath() + ".new"
	if err == nil {
		err = os.WriteFile(tmp, data, 0o600)
	}
	if err == nil {
		err = os.Rename(tmp, r.statePath())
	}
	if err != nil {
		r.stateErr = "the replication state can't be saved (" + err.Error() + ")"
		r.o.Log.Error("ha replicator: the replication state can't be saved", "err", err)
		return err
	}
	r.stateErr = ""
	return nil
}

// settings are the sync link's, from the running config.
type settings struct {
	on              bool
	local, peer     string
	port            int
	pin, configRole string
	configSync      bool
	conntrackSync   bool
	rate            int
	runtimeOn       bool
}

func (r *Replicator) settings() settings {
	_, c := r.o.Source.Running()
	e := &schema.Effective{Registry: r.o.Registry, Config: c}
	g := e.Rows(schemaha.Path)[0]
	s := e.Rows(schemaha.SyncPath)[0]
	return settings{on: !g.Get("disabled").Bool(), local: s.Get("local-address").Str(), peer: s.Get("peer-address").Str(),
		port: int(s.Get("config-port").Int()), pin: g.Get("peer-certificate").Str(), configRole: g.Get("config-role").Str(),
		configSync: s.Get("config-sync").Bool(), conntrackSync: s.Get("conntrack-sync").Bool(), rate: int(s.Get("runtime-rate").Int()), runtimeOn: s.Get("runtime-state-sync").Bool()}
}

// Run serves the channel until ctx ends: a listener on local-address, a dialler to the peer, and
// the heartbeat. It follows the settings as commits change them. A change to the rate or to the
// runtime stream's switch doesn't restart the connections, as they're applied each tick. When the
// connections do restart, the old listener is closed before the new one listens.
func (r *Replicator) Run(ctx context.Context) {
	var (
		grp struct {
			cancel context.CancelFunc
			served chan struct{} // closed when the current serve has returned and closed its listener
		}
		cur settings
	)
	stop := func() {
		if grp.cancel != nil {
			grp.cancel()
			<-grp.served
		}
		grp.cancel = nil
	}
	r.mu.Lock()
	r.runCtx = ctx
	r.mu.Unlock()
	tick := time.NewTicker(r.poll)
	defer tick.Stop()
	for {
		s := r.settings()
		r.Runtime.SetRate(s.rate, s.runtimeOn)
		if s.restartKey() != cur.restartKey() {
			stop()
			cur = s
			if s.on && s.local != "" && s.peer != "" {
				c, cancel := context.WithCancel(ctx)
				served := make(chan struct{})
				grp.cancel, grp.served = cancel, served
				if r.onStart != nil {
					r.onStart(s)
				}
				go func() { defer close(served); r.serve(c, s) }()
				go r.dial(c, s)
			}
		}
		select {
		case <-ctx.Done():
			stop()
			return
		case <-tick.C:
		}
	}
}

// restartKey is the settings that the listener and dialler are built from.
func (s settings) restartKey() settings {
	s.rate, s.runtimeOn = 0, false
	return s
}

func hostPort(a string, port int) string { return net.JoinHostPort(a, strconv.Itoa(port)) }

func (r *Replicator) tls(s settings) *tls.Config {
	return tlsConfig(r.identity, r.accept)
}

// serve accepts the peer's connection and reads what it sends. A listen or an accept that fails
// is retried with a growing wait until ctx ends; the listener is closed before serve returns.
func (r *Replicator) serve(ctx context.Context, s settings) {
	addr := hostPort(s.local, s.port)
	slots := make(chan struct{}, maxAccepted)
	wait := retryMin
	for ctx.Err() == nil {
		l, err := r.o.Listen(addr)
		if err != nil {
			r.o.Log.Error("ha replicator: can't listen, will retry", "addr", addr, "err", err, "in", wait)
		} else {
			wait = retryMin
			err = r.acceptLoop(ctx, l, s, slots)
			l.Close()
			if ctx.Err() != nil {
				return
			}
			r.o.Log.Error("ha replicator: the listener failed, will listen again", "addr", addr, "err", err, "in", wait)
		}
		r.wait(ctx, wait)
		wait = min(2*wait, retryMax)
	}
}

// acceptLoop returns the error that ended accepting. At most maxAccepted connections are served at
// once; one past that is closed at once. Each connection has its own lifetime: it ends with ctx, with
// a handshake that takes too long, or with a peer that goes quiet.
func (r *Replicator) acceptLoop(ctx context.Context, l net.Listener, s settings, slots chan struct{}) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for {
		raw, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			r.o.Log.Warn("ha replicator: too many connections, one was closed", "from", raw.RemoteAddr())
			raw.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			r.handle(ctx, raw, s)
		}()
	}
}

func (r *Replicator) handle(ctx context.Context, raw net.Conn, s settings) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn := tls.Server(raw, r.tls(s))
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	hctx, hcancel := context.WithTimeout(ctx, r.hsTimeout)
	err := conn.HandshakeContext(hctx)
	hcancel()
	if err != nil {
		r.o.Log.Warn("ha replicator: a connection was refused", "from", raw.RemoteAddr(), "err", err)
		return
	}
	r.notePeerCert(conn.ConnectionState())
	br := bufio.NewReaderSize(idleReader{conn, r.idleTimeout}, 1<<20)
	first, ferr := firstLine(br)
	if ferr == nil {
		var fh fileHeader
		if json.Unmarshal(first, &fh) == nil && fh.Type == "update-file" {
			r.receiveFile(conn, br, fh)
			return
		}
	}
	sc := bufio.NewScanner(io.MultiReader(bytes.NewReader(first), br))
	sc.Buffer(make([]byte, min(1<<20, maxMessage)), maxMessage)
	for sc.Scan() {
		var m Msg
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			r.o.Log.Warn("ha replicator: a message from the peer could not be read", "err", err)
			continue
		}
		r.receive(ctx, m)
	}
	// A message over the limit ends the stream. Said here, and shown as this box's reason for not syncing,
	// which the heartbeat carries to the primary: otherwise the primary sends the same commit every ten
	// seconds for ever and neither box says why (A-3020).
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) {
		why := fmt.Sprintf("the primary's message is larger than %d MiB, the most this box reads: the shared config is "+tooLargeWords+" to replicate", maxMessage>>20)
		r.o.Log.Error("ha replicator: "+why, "limit", maxMessage)
		r.mu.Lock()
		r.blocked = why
		r.mu.Unlock()
	}
}

// tooLargeWords is how a secondary's reason says the primary's message is over its limit, and tooLargeBackoff
// how long the primary waits before it sends the same tree again after that.
const (
	tooLargeWords   = "too large"
	tooLargeBackoff = 10 * time.Minute
)

// maxMessage is the longest line, one commit's whole shared config with its secrets, a box reads from
// its peer. A variable for the test.
var maxMessage = 64 << 20

// idleReader gives each read a deadline, so a peer that stops sending is dropped, while one that
// is sending a large message is not.
type idleReader struct {
	c net.Conn
	d time.Duration
}

func (i idleReader) Read(p []byte) (int, error) {
	i.c.SetReadDeadline(time.Now().Add(i.d))
	return i.c.Read(p)
}

// dial keeps a connection to the peer and sends heartbeats, commits and acks on it.
func (r *Replicator) dial(ctx context.Context, s settings) {
	for ctx.Err() == nil {
		raw, err := r.o.Dial(ctx, hostPort(s.peer, s.port))
		if err != nil {
			sleep(ctx, time.Second)
			continue
		}
		conn := tls.Client(raw, r.tls(s))
		if err := conn.HandshakeContext(ctx); err != nil {
			r.o.Log.Warn("ha replicator: the peer was refused", "err", err)
			conn.Close()
			sleep(ctx, 2*time.Second)
			continue
		}
		r.notePeerCert(conn.ConnectionState())
		r.send(ctx, conn, s)
		conn.Close()
		sleep(ctx, time.Second)
	}
}

// notePeerCert keeps when the peer's certificate ends, from a handshake that passed the pin.
func (r *Replicator) notePeerCert(cs tls.ConnectionState) {
	if len(cs.PeerCertificates) == 0 {
		return
	}
	r.mu.Lock()
	r.peerCertEnd = cs.PeerCertificates[0].NotAfter
	r.mu.Unlock()
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (r *Replicator) send(ctx context.Context, conn net.Conn, s settings) {
	enc := json.NewEncoder(conn)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	write := func(m Msg) bool {
		conn.SetWriteDeadline(r.o.Now().Add(10 * time.Second))
		return enc.Encode(m) == nil
	}
	r.mu.Lock()
	gen := r.idGen
	r.mu.Unlock()
	if !write(r.hello()) {
		return
	}
	// A fresh connection: the peer gets everything held, as it may have missed some.
	r.Runtime.Resend()
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-r.out:
			if !write(m) {
				return
			}
		case <-tick.C:
			r.mu.Lock()
			renewed := r.idGen != gen
			r.mu.Unlock()
			if renewed {
				// This box moved to its renewed certificate: the next connection offers it.
				return
			}
			if !write(r.hello()) {
				return
			}
			if m, ok := r.commitDue(); ok && !write(m) {
				return
			}
			if m, ok := r.totpDue(); ok && !write(m) {
				return
			}
			if es := r.Runtime.Take(); len(es) > 0 && !write(Msg{Type: "runtime", Entries: es}) {
				return
			}
		}
	}
}

// hello is this box's heartbeat.
func (r *Replicator) hello() Msg {
	rev, c := r.o.Source.Running()
	l := r.o.Local()
	// settings() reads the engine, so it is read before the lock is taken.
	s := r.settings()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.localInstances, r.localRIDs = l.Instances, l.RouterIDs
	seq := r.st.Seq
	if s.configRole == "primary" {
		seq = rev
	}
	next := ""
	if r.next != nil {
		next = r.next.Fingerprint
	}
	totpHash := ""
	if r.o.Enrolments != nil {
		totpHash, _ = r.o.Enrolments.EnrolmentHash()
	}
	ownHash := schemaha.SharedHash(r.o.Registry, c)
	applied := ""
	if r.appliedFrom != "" && r.appliedOwn == ownHash {
		applied = r.appliedFrom
	}
	return Msg{Applied: applied, TOTPHash: totpHash, Next: next, PinnedNext: r.peerNext, Type: "hello", Role: l.Role, ConfigRole: s.configRole, Priority: l.Priority, Maintenance: l.Maintenance, Checks: l.Checks,
		LastCheckFailover: l.LastCheckFailover, Time: r.o.Now(), Epoch: r.st.Epoch, Seq: seq, Hash: ownHash,
		Schema: r.schemaVersion(), Versions: l.Versions, LinkLocals: l.LinkLocals, Addrs4: l.Addrs4, Instances: l.Instances, RouterIDs: l.RouterIDs, Blocked: r.blocked, Freeze: l.Freeze, Running: l.Running, UpdateState: l.UpdateState, ActiveOnlyBusy: l.ActiveOnlyBusy, Health: &l.Health, NotReady: l.NotReady,
		Rules: schemaha.RulesetHash(r.o.Registry, c)}
}

// totpDue is either box's: its TOTP enrolments, when the peer's hash of them differs, it is up to date
// on the sync channel, and the same pair of hashes has not just been sent. A peer that sends no hash
// does not take them. The merge on the other side settles both to one set, so the hashes meet.
func (r *Replicator) totpDue() (Msg, bool) {
	if r.o.Enrolments == nil || !r.settings().configSync {
		return Msg{}, false
	}
	// The cheap hash first: building the set reads the file and decrypts every secret, and a pair that
	// agrees, which is nearly always, needs neither.
	hash, err := r.o.Enrolments.EnrolmentHash()
	if err != nil {
		r.mu.Lock()
		r.totpErr = "this box's TOTP enrolments can't be read: " + err.Error()
		r.mu.Unlock()
		return Msg{}, false
	}
	r.mu.Lock()
	if r.peerAt.IsZero() || r.peer.TOTPHash == "" || r.peer.TOTPHash == hash || (r.totpSent == hash+"/"+r.peer.TOTPHash && r.o.Now().Sub(r.totpSentAt) < 10*time.Second) {
		r.mu.Unlock()
		return Msg{}, false
	}
	r.mu.Unlock()
	data, hash, err := r.o.Enrolments.EnrolmentSync()
	if err != nil {
		r.mu.Lock()
		r.totpErr = "this box's TOTP enrolments can't be read: " + err.Error()
		r.mu.Unlock()
		return Msg{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peerAt.IsZero() || r.peer.TOTPHash == "" || r.peer.TOTPHash == hash {
		return Msg{}, false
	}
	r.totpSent, r.totpSentAt = hash+"/"+r.peer.TOTPHash, r.o.Now()
	return Msg{Type: "totp", TOTP: data, TOTPHash: hash}, true
}

// commitDue is the primary's: the shared tree when the peer's differs, it's settled, and nothing
// is in flight. Each is the whole shared tree, so a missed one, a restart or a pruned log need
// nothing more: the next is complete.
func (r *Replicator) commitDue() (Msg, bool) {
	s := r.settings()
	if s.configRole != "primary" {
		// Neither state belongs to a box that isn't the primary.
		r.mu.Lock()
		r.conflict, r.diverged = "", ""
		r.mu.Unlock()
		return Msg{}, false
	}
	if !s.configSync || !r.o.Source.Settled() {
		return Msg{}, false
	}
	rev, c := r.o.Source.Running()
	hash := schemaha.SharedHash(r.o.Registry, c)
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.peerAt.IsZero():
		return Msg{}, false
	case r.syncedLocked(hash, true):
		// The same tree on both: no conflict or divergence is left to report.
		r.conflict, r.diverged = "", ""
		return Msg{}, false
	case r.peer.ConfigRole == "primary":
		r.conflict = "both boxes have config-role=primary: replication stops until one is secondary (E-HA-2)"
		return Msg{}, false
	case r.peer.ConfigRole != "secondary":
		return Msg{}, false
	case r.peer.Epoch > r.st.Epoch:
		r.diverged = fmt.Sprintf("the peer has epoch %d, above this box's %d: it was promoted, so this box doesn't push. resync-config takes its config", r.peer.Epoch, r.st.Epoch)
		if path := r.keepDivergedLocked(rev, hash, c); path != "" {
			r.diverged += ". This box's shared config at its revision " + strconv.Itoa(rev) + ", which the peer doesn't have, is kept at " + path + " for export: nothing merges it"
		}
		return Msg{}, false
	case r.sentHash == hash && r.o.Now().Sub(r.sentAt) < 10*time.Second:
		return Msg{}, false
	case r.sentHash == hash && strings.Contains(r.peer.Blocked, tooLargeWords) && r.o.Now().Sub(r.sentAt) < tooLargeBackoff:
		// The secondary said this tree is too large for the line. It was said once, on both boxes; sending the
		// same whole tree every ten seconds only fills the link and starves the heartbeats. It is tried again
		// after a longer while, in case the secondary changed (A-3444).
		return Msg{}, false
	}
	r.conflict, r.diverged = "", ""
	sh, _ := schemaha.Split(r.o.Registry, c)
	data, err := json.Marshal(sh)
	if err != nil {
		return Msg{}, false
	}
	m := Msg{Type: "commit", Epoch: r.st.Epoch, Seq: rev, Hash: hash, Schema: r.schemaVersion(), Shared: data, Author: "replica", Message: fmt.Sprintf("replicated from the primary's revision %d", rev)}
	// The identity numbers of the shared tree's rows go with it, never a node row's.
	if src, ok := r.o.Source.(IDSource); ok {
		rows := map[string]bool{}
		for _, p := range sh.Paths() {
			for _, row := range sh.Rows(p) {
				rows[row.ID] = true
			}
		}
		for pool, owners := range src.AllocatedIDs() {
			for owner, n := range owners {
				if !rows[owner] {
					continue
				}
				if m.IDs == nil {
					m.IDs = map[schema.PoolName]map[string]uint32{}
				}
				if m.IDs[pool] == nil {
					m.IDs[pool] = map[string]uint32{}
				}
				m.IDs[pool][owner] = n
			}
		}
	}
	if r.o.Secrets != nil {
		m.Secrets = map[string][]byte{}
		for _, ref := range sh.SecretRefs(r.o.Registry) {
			if v, err := r.o.Secrets.Get(ref); err == nil {
				m.Secrets[ref] = v
			}
		}
	}
	m.Retired = retiredOf(r.o.Secrets)
	r.sentHash, r.sentAt = hash, r.o.Now()
	return m, true
}

// queue puts an ack on the dial side's channel. When that is full, because the outbound connection
// is down or slow, the ack is lost: it is counted and logged, not silent. A lost runtime ack
// is made good by the next resend, which the peer acks again; a lost commit ack by the next commit.
func (r *Replicator) queue(m Msg) {
	select {
	case r.out <- m:
	default:
		n := r.dropped.Add(1)
		r.o.Log.Warn("ha replicator: an ack was dropped, as the link to the peer is down or busy", "type", m.Type, "seq", m.Seq, "dropped", n)
	}
}

// DroppedAcks is how many acks were lost since start.
func (r *Replicator) DroppedAcks() int64 { return r.dropped.Load() }

// receive handles one message from the peer.
func (r *Replicator) receive(ctx context.Context, m Msg) {
	switch m.Type {
	case "hello":
		r.mu.Lock()
		r.peer, r.peerAt = m, r.o.Now()
		r.rotateLocked(m)
		r.mu.Unlock()
	case "ack":
		r.mu.Lock()
		changed := !m.OK && m.Error != r.acked.Error
		r.acked = m
		r.mu.Unlock()
		if changed {
			r.o.Log.Warn("ha replicator: the peer didn't take the config", "seq", m.Seq, "err", m.Error)
		}
	case "runtime":
		// Handed to the worker: applying entries can take a process or a transaction each, and this
		// goroutine must go on reading heartbeats. A full queue turns the message away, counted.
		r.startWorkers()
		select {
		case r.rtq <- m.Entries:
		default:
			r.Runtime.noteUnkept(m.Entries)
			r.o.Log.Warn("ha replicator: runtime state was turned away, as the apply queue is full", "entries", len(m.Entries))
		}
	case "runtime-ack":
		r.Runtime.Acked(m.Acks)
	case "update-install", "update-revert":
		r.answerUpdate(ctx, m)
	case "update-install-ack", "update-revert-ack":
		r.upd.deliver(m)
	case "commit":
		// A commit can take seconds to apply: it goes to its worker, newest kept (S-11).
		r.startWorkers()
		r.commitMu.Lock()
		r.commitMsg = &m
		r.commitMu.Unlock()
		select {
		case r.commitSig <- struct{}{}:
		default:
		}
	case "totp":
		r.receiveTOTP(ctx, m)
	}
}

// runtimeQueue is how many runtime messages wait for the worker: at the default rate that is more than
// a minute of the peer's sending.
const runtimeQueue = 64

// startWorkers starts, once, the goroutines that apply what the reader hands them. They end with Run's
// context (or never, for a replicator used without Run, as in a test).
func (r *Replicator) startWorkers() {
	r.workers.Do(func() {
		r.mu.Lock()
		ctx := r.runCtx
		r.mu.Unlock()
		if ctx == nil {
			ctx = context.Background()
		}
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case es := <-r.rtq:
					acks, err := r.Runtime.Receive(ctx, es)
					if err != nil {
						r.o.Log.Warn("ha replicator: runtime state didn't apply", "err", err)
					}
					if len(acks) > 0 {
						r.queue(Msg{Type: "runtime-ack", Acks: acks})
					}
				}
			}
		}()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-r.commitSig:
				}
				r.commitMu.Lock()
				m := r.commitMsg
				r.commitMsg = nil
				r.commitMu.Unlock()
				if m != nil {
					r.queue(r.apply(ctx, *m))
				}
			}
		}()
	})
}

// receiveTOTP merges the peer's TOTP enrolments.
func (r *Replicator) receiveTOTP(ctx context.Context, m Msg) {
	if r.o.Enrolments == nil || !r.settings().configSync {
		return
	}
	n, err := r.o.Enrolments.MergeEnrolments(ctx, m.TOTP)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.totpErr = "the peer's TOTP enrolments didn't merge: " + err.Error()
		r.o.Log.Warn("ha replicator: the peer's TOTP enrolments didn't merge", "err", err)
		return
	}
	r.totpErr = ""
	if n > 0 {
		r.o.Log.Info("ha replicator: TOTP enrolments taken from the peer", "users", n)
	}
}

// apply is the secondary's side. A lower epoch can't push; an unchanged tree is acked at once; a
// tree that doesn't apply stops replication, sync-blocked with the reason, and later commits are
// tried again whole, never skipped past.
func (r *Replicator) apply(ctx context.Context, m Msg) Msg {
	// One apply at a time, whichever connection it came on (S-7).
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	s := r.settings()
	ack := Msg{Type: "ack", Seq: m.Seq, Epoch: m.Epoch}
	r.mu.Lock()
	epoch, seq, stateErr := r.st.Epoch, r.st.Seq, r.stateErr
	r.mu.Unlock()
	switch {
	case stateErr != "":
		ack.Error = stateErr + ": run resync-config to start from the primary's tree"
		return ack
	case m.Epoch == epoch && m.Seq < seq:
		ack.Error = fmt.Sprintf("revision %d is older than the %d this box has at epoch %d: run resync-config if the primary was restored from a backup", m.Seq, seq, epoch)
		return ack
	case s.configRole != "secondary":
		ack.Error = "this box isn't the config secondary"
		return ack
	case !s.configSync:
		ack.Error = "config-sync is off on this box"
		return ack
	case m.Epoch < epoch:
		ack.Error = fmt.Sprintf("epoch %d is below this box's %d: the sender was replaced as primary", m.Epoch, epoch)
		return ack
	}
	_, running := r.o.Source.Running()
	ownHash := schemaha.SharedHash(r.o.Registry, running)
	r.mu.Lock()
	appliedAlready := r.appliedFrom != "" && r.appliedFrom == m.Hash && r.appliedOwn == ownHash
	r.mu.Unlock()
	if ownHash == m.Hash || appliedAlready {
		// The tree is here already; its numbers are taken all the same, for the next reconcile.
		if a, ok := r.o.Applier.(IDAdopter); ok {
			if err := a.AdoptIDs(ctx, m.IDs); err != nil {
				ack.Error = err.Error()
				return ack
			}
		}
		// Whatever blocked the sync is gone: the trees are the same. The epoch and the
		// sequence are recorded all the same, so the fence holds after a resync of a tree that matched (S-7).
		r.mu.Lock()
		r.blocked = ""
		if m.Epoch >= r.st.Epoch {
			r.st.Epoch, r.st.Seq = m.Epoch, m.Seq
			r.epochA.Store(int64(r.st.Epoch))
			if err := r.save(); err != nil {
				ack.Error = r.stateErr
				r.mu.Unlock()
				return ack
			}
		}
		r.mu.Unlock()
		ack.OK = true
		return ack
	}
	// A tree from a newer schema than this box reads is refused before it is decoded, for its cause and not
	// for the first field this box does not know. An older tree is migrated forward by the decode.
	if m.Schema > r.schemaVersion() {
		err := errNewerSchema(m.Schema, r.schemaVersion(), "the primary")
		r.mu.Lock()
		r.blocked = err.Error()
		r.mu.Unlock()
		ack.Error = err.Error()
		return ack
	}
	shared, problems, err := schema.DecodeConfig(r.o.Registry, m.Shared)
	if err == nil && len(problems) > 0 {
		err = fmt.Errorf("%s %s: %s", problems[0].Path, problems[0].Field, problems[0].Message)
	}
	if err == nil {
		// Before the config applies, so a token retired on the primary is dead here before its row arrives.
		err = mergeRetired(r.o.Secrets, m.Retired)
	}
	if err == nil && r.o.Secrets != nil {
		for ref, v := range m.Secrets {
			if err = r.o.Secrets.PutAt(ref, v); err != nil {
				break
			}
		}
	}
	if a, ok := r.o.Applier.(IDAdopter); ok && err == nil {
		err = a.AdoptIDs(ctx, m.IDs)
	}
	if err == nil {
		err = r.o.Applier.Apply(ctx, shared, m.Author, m.Message)
	}
	appliedOwn := ""
	if err == nil {
		_, after := r.o.Source.Running()
		appliedOwn = schemaha.SharedHash(r.o.Registry, after)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.blocked = fmt.Sprintf("the primary's revision %d didn't apply here: %v", m.Seq, err)
		ack.Error = r.blocked
		return ack
	}
	// A promote-config made while this applied raised the epoch: it stands, and the sender, now
	// replaced, is told so (S-7).
	if r.st.Epoch > m.Epoch {
		ack.Error = fmt.Sprintf("epoch %d is below this box's %d: this box was promoted while the tree applied", m.Epoch, r.st.Epoch)
		return ack
	}
	r.blocked = ""
	r.appliedFrom, r.appliedOwn = m.Hash, appliedOwn
	r.st.Epoch, r.st.Seq = m.Epoch, m.Seq
	r.epochA.Store(int64(r.st.Epoch))
	if err := r.save(); err != nil {
		r.blocked = "the primary's revision " + fmt.Sprint(m.Seq) + " applied here but " + r.stateErr
		ack.Error = r.blocked
		return ack
	}
	ack.OK = true
	return ack
}

// syncedLocked says the peer holds this box's shared tree. The hashes agree when both read one schema
// version. Across two versions they never do, so the secondary says which primary hash it last applied
// (A-4091): the primary takes that as the same tree while it is its own current hash, and the secondary
// takes its own apply of the primary's hash as the same tree while its tree is still the one that made.
// The caller holds mu.
func (r *Replicator) syncedLocked(hash string, primary bool) bool {
	if r.peer.Hash == hash {
		return true
	}
	if primary {
		return r.peer.Applied != "" && r.peer.Applied == hash
	}
	return r.appliedFrom != "" && r.appliedFrom == r.peer.Hash && r.appliedOwn == hash
}

// PeerTree is the peer's config role, its config sequence and its schema version, for update-pair's
// precheck and its wait for a peer that is the config primary on a newer schema (A-4091). The bool is
// false when the peer has not been heard from.
func (r *Replicator) PeerTree() (configRole string, seq, schemaVersion int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peerAt.IsZero() || r.o.Now().Sub(r.peerAt) > 3*time.Second {
		return "", 0, 0, false
	}
	return r.peer.ConfigRole, r.peer.Seq, r.peer.Schema, true
}

// MarkAgreed is update-pair's precheck saying the pair is in sync now: when the peer is the config
// primary its config sequence is kept, to tell later whether its tree has changed since (A-4091).
func (r *Replicator) MarkAgreed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.agreed = r.peer.ConfigRole == "primary" && !r.peerAt.IsZero()
	r.agreedSeq = r.peer.Seq
}

// PeerTreeUnchanged says the peer is the config primary on a newer schema than this box reads, so this
// box can never take its tree (E-HA-52), and its tree has not changed since MarkAgreed: its config
// sequence is the one the precheck saw, with commits frozen on both boxes since. update-pair goes on
// then, and says so in the step's record (A-4091, A-3961).
func (r *Replicator) PeerTreeUnchanged() (bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.agreed || r.peerAt.IsZero() || r.o.Now().Sub(r.peerAt) > 3*time.Second {
		return false, ""
	}
	if r.peer.ConfigRole != "primary" || r.peer.Schema <= r.schemaVersion() || r.peer.Seq != r.agreedSeq {
		return false, ""
	}
	return true, fmt.Sprintf("the peer is the config primary on schema %d, which this box reads as %d and cannot take: its tree has not changed since the precheck (revision %d)", r.peer.Schema, r.schemaVersion(), r.agreedSeq)
}

// SchemaVersion is the schema version this box reads.
func (r *Replicator) SchemaVersion() int { return r.schemaVersion() }

// Promote makes this box's epoch one above the highest it has seen, for promote-config. The
// operator then commits config-role=primary here, a node setting.
func (r *Replicator) Promote() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peer.Epoch > r.st.Epoch {
		r.st.Epoch = r.peer.Epoch
	}
	r.st.Epoch++
	r.epochA.Store(int64(r.st.Epoch))
	r.save() // a failure is in status as sync-blocked
	return r.st.Epoch
}

// Resync forgets what this box has applied, so the primary's next heartbeat sends its tree, which
// this box applies whatever its epoch was: resync-config.
func (r *Replicator) Resync() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	// A config is never down-converted: while the primary's schema is newer than this box's, the snapshot
	// it would send is one this box cannot read (A-1404).
	if r.peer.Schema > r.schemaVersion() {
		return errNewerSchema(r.peer.Schema, r.schemaVersion(), "the primary")
	}
	r.st.Epoch, r.st.Seq = 0, 0
	r.epochA.Store(0)
	r.blocked, r.diverged = "", ""
	r.stateErr = ""
	return r.save()
}

// ErrNoPeer is a peer that hasn't been heard from.
var ErrNoPeer = errors.New("the peer hasn't been heard from on the sync link")

// Peer is the peer's view for the role machine: reachable while a heartbeat came in the last 3 s.
func (r *Replicator) Peer() role.Peer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peerAt.IsZero() || r.o.Now().Sub(r.peerAt) > 3*time.Second {
		return role.Peer{}
	}
	p := role.Peer{Reachable: true, Role: r.peer.Role, Priority: r.peer.Priority, ConfigRole: r.peer.ConfigRole, Maintenance: r.peer.Maintenance, ActiveOnlyBusy: r.peer.ActiveOnlyBusy,
		Checks: r.peer.Checks, LastCheckFailover: r.peerFailoverOnOurClock(), ClockSkew: r.peer.Time.Sub(r.peerAt)}
	if r.peer.Health != nil {
		p.Health = *r.peer.Health
	}
	return p
}

// peerFailoverOnOurClock is when the peer last failed over on a check, on this box's clock: the peer's
// time is in its clock, so it is taken as how long before its own heartbeat it was, and put that long
// before the heartbeat's arrival. A clock skew then neither lengthens nor shortens hold-down, and a time
// after the heartbeat's own is no failover at all. The caller holds mu.
func (r *Replicator) peerFailoverOnOurClock() time.Time {
	t := r.peer.LastCheckFailover
	if t.IsZero() || r.peer.Time.IsZero() || t.After(r.peer.Time) {
		return time.Time{}
	}
	return r.peerAt.Add(-r.peer.Time.Sub(t))
}

// Status is the replicator's part of /system/ha/status.
func (r *Replicator) Status() map[string]any {
	rev, c := r.o.Source.Running()
	hash := schemaha.SharedHash(r.o.Registry, c)
	s := r.settings()
	// The stream's counts are read before mu is taken: the stream never calls out holding its lock now,
	// but nothing here should hold mu while it takes another lock.
	rtLag, rtUnkept := r.Runtime.Lag(), r.Runtime.Unkept()
	r.mu.Lock()
	defer r.mu.Unlock()
	seq := r.st.Seq
	if s.configRole == "primary" {
		seq = rev
	}
	out := map[string]any{"config-sequence": fmt.Sprint(seq), "config-epoch": fmt.Sprint(r.st.Epoch), "schema-version": fmt.Sprint(r.schemaVersion()),
		"pair-certificate-expiry": r.id.NotAfter.UTC().Format(time.RFC3339), "sync-blocked": r.blocked, "diverged": r.diverged}
	out["totp-sync"] = "ok"
	if r.totpErr != "" {
		out["totp-sync"] = r.totpErr
	}
	if r.conflict != "" {
		out["sync-blocked"] = r.conflict
	}
	if r.stateErr != "" {
		out["sync-blocked"] = r.stateErr
	}
	rlag := []string{}
	for class, n := range rtLag {
		rlag = append(rlag, fmt.Sprintf("%s: %d waiting", class, n))
	}
	for class, n := range rtUnkept {
		rlag = append(rlag, fmt.Sprintf("%s: %d not kept, as the stream's tables were full", class, n))
	}
	sort.Strings(rlag)
	out["runtime-state-lag"] = rlag
	if r.peerAt.IsZero() {
		for _, f := range []string{"peer-config-sequence", "replication-lag", "config-in-sync", "peer-schema-version", "peer-keepalived-version", "peer-conntrackd-version", "peer-certificate-expiry"} {
			out[f] = "unknown: the peer hasn't been heard from"
		}
		return out
	}
	if !r.peerCertEnd.IsZero() {
		out["peer-certificate-expiry"] = r.peerCertEnd.UTC().Format(time.RFC3339)
	}
	out["peer-config-sequence"] = fmt.Sprint(r.peer.Seq)
	synced := r.syncedLocked(hash, s.configRole == "primary")
	out["config-in-sync"] = fmt.Sprint(synced)
	if !s.configSync {
		// Nothing replicates, so nothing can be behind: takeover-ready doesn't wait for it.
		out["config-in-sync"] = "not compared: config-sync=no"
	}
	lag := seq - r.peer.Seq
	if s.configRole == "secondary" {
		lag = r.peer.Seq - seq
	}
	// The same shared tree on both is no lag, whatever the numbers: a node commit on the primary is a
	// revision with nothing to send (the lab's held pair showed "1 commits" for ever after one).
	if lag < 0 || synced {
		lag = 0
	}
	out["replication-lag"] = fmt.Sprintf("%d commits", lag)
	out["peer-schema-version"] = fmt.Sprint(r.peer.Schema)
	out["peer-keepalived-version"] = r.peer.Versions["keepalived"]
	out["peer-conntrackd-version"] = r.peer.Versions["conntrackd"]
	ms := append(Mismatches(r.localInstances, r.peer.Instances), RouterIDMismatches(r.localRIDs, r.peer.RouterIDs)...)
	if !s.configSync && s.conntrackSync && r.peer.Rules != "" && r.peer.Rules != schemaha.RulesetHash(r.o.Registry, c) {
		ms = append(ms, "E-HA-47: the firewall's config differs between the boxes, with config-sync=no and conntrack-sync=yes: flows would be committed into a firewall that disagrees about them")
	}
	if len(ms) > 0 {
		out["instance-mismatch"] = strings.Join(ms, "; ")
	}
	if r.peer.Blocked != "" && s.configRole == "primary" {
		out["sync-blocked"] = "on the secondary: " + r.peer.Blocked
	}
	return out
}

// PeerReady says why a planned hand-over to the peer should wait, or is empty: the peer says it is not
// ready to take over (its connection-state copy has only just started), its shared config is not the
// same as this box's, or its last replicated commit did not apply. Nothing is said of a peer that has
// not been heard from, which the role machine refuses for its own reason (A-3018).
func (r *Replicator) PeerReady() string {
	st := r.Status()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peerAt.IsZero() || r.o.Now().Sub(r.peerAt) > 3*time.Second {
		return ""
	}
	switch {
	case r.peer.NotReady != "":
		return "the peer is not ready to take over: " + r.peer.NotReady
	case st["config-in-sync"] == "false":
		why := "the peer's shared config is not the same as this box's yet"
		if b, _ := st["sync-blocked"].(string); b != "" {
			why += " (" + b + ")"
		}
		return why
	}
	return ""
}

// PeerFreeze is the peer's update-pair freeze, from its last heartbeat while it's heard from.
func (r *Replicator) PeerFreeze() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peerAt.IsZero() || r.o.Now().Sub(r.peerAt) > 3*time.Second {
		return ""
	}
	return r.peer.Freeze
}

// PeerAddrs4 are the peer's IPv4 addresses on its VRRP interfaces, for the vrrp rows, as it last
// said: kept while it's away, so a peer that reboots doesn't widen them.
func (r *Replicator) PeerAddrs4() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.peer.Addrs4...)
}

// PeerLinkLocals are the peer's link-local addresses, for the vrrp rows.
func (r *Replicator) PeerLinkLocals() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.peer.LinkLocals...)
}

// Fingerprint is this box's pair certificate's, for pair.
func (r *Replicator) Fingerprint() string { return r.identity().Fingerprint }

// Retirer is a secret store that keeps the retired set of API token secrets (A-1492).
type Retirer interface {
	RetiredSet() map[string]string
	MergeRetired(map[string]string) error
}

func retiredOf(s Secrets) map[string]string {
	if r, ok := s.(Retirer); ok {
		return r.RetiredSet()
	}
	return nil
}

func mergeRetired(s Secrets, in map[string]string) error {
	if len(in) == 0 {
		return nil
	}
	if r, ok := s.(Retirer); ok {
		return r.MergeRetired(in)
	}
	return nil
}
