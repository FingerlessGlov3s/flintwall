package logd

import (
	"strconv"
	"time"
)

// The protocol between the core and flintwall-logd, which is Rust since A-801 (rust/logd): one JSON
// object a line each way, over a Unix stream socket. Every request has an id and an op, and every
// reply carries the id. A follow's replies keep coming until the connection closes. Who may do what
// is decided by the peer's credentials, which logd reads from the socket. This package is the core's
// end: these types, the client, and the shipper. rust/logd/testdata/protocol holds what each side
// writes, and both sides' tests read the other's (TestProtocolGoldens, protocol_goldens in Rust).

// ProtocolVersion changes when a request or reply changes incompatibly.
const ProtocolVersion = 1

// Request is one line from a client.
type Request struct {
	ID      uint64  `json:"id"`
	Op      string  `json:"op"`
	Config  *Config `json:"config,omitempty"`
	Entries []Entry `json:"entries,omitempty"`
	Durable bool    `json:"durable,omitempty"`
	Filter  *Filter `json:"filter,omitempty"`
	Action  string  `json:"action,omitempty"`
	Verb    string  `json:"verb,omitempty"`
	// Asker is whose read this is, for the disk search's turn: logd gives a waiting search of another asker the
	// turn before a second of the one that just had it (A-3974, A-4280). The core's own reads are "system".
	Asker string `json:"asker,omitempty"`
}

// Reply is one line back.
type Reply struct {
	ID       uint64  `json:"id"`
	Error    string  `json:"error,omitempty"`
	Version  int     `json:"version,omitempty"`
	Hash     string  `json:"hash,omitempty"`
	Revision int     `json:"revision,omitempty"`
	FromCore bool    `json:"from-core,omitempty"`
	Config   *Config `json:"config,omitempty"`
	Accepted int     `json:"accepted,omitempty"`
	Entries  []Entry `json:"entries,omitempty"`
	Entry    *Entry  `json:"entry,omitempty"`
	Lost     uint64  `json:"lost,omitempty"`
	Status   *Status `json:"status,omitempty"`
}

// ReadOps are what a reader group's member may ask for. The rest need the core's privilege.
var ReadOps = []string{"hello", "get-config", "read", "follow", "status"}

// Sources are where messages come in, as status counts them.
var Sources = []string{"syslog", "kernel", "nflog", "core"}

// Status is everything logd counts.
type Status struct {
	Revision   int               `json:"revision"`
	ConfigHash string            `json:"config-hash"`
	FromCore   bool              `json:"from-core"`
	ConfigErr  string            `json:"config-error,omitempty"`
	Started    time.Time         `json:"started"`
	Received   map[string]uint64 `json:"received"`
	Dropped    map[string]uint64 `json:"dropped"`
	Unmatched  uint64            `json:"unmatched"`
	// Entries a rule sent to an action that was being remade by a config change, and so not in the pipeline.
	NoAction uint64 `json:"no-action"`
	Intake   int    `json:"intake"`
	Refused  uint64 `json:"refused"`
	// Reservations of sequence numbers that could not be written to the state dataset.
	SequenceWriteErrors uint64 `json:"sequence-write-errors"`
	// Things in the kept sequence file that could not be used when the worker started: entry ids
	// then start again, which a reader that follows with after does not see.
	SequenceReadErrors uint64 `json:"sequence-read-errors"`
	// /dev/log datagrams longer than logd reads, cut by the kernel.
	SyslogTruncated uint64 `json:"syslog-truncated"`
	// Reads' replies cut off as their reader didn't take them within 10 s.
	ReadRepliesCut uint64 `json:"read-replies-cut"`
	// Disk searches refused while another ran, lines over the length a search reads, and the priority
	// searches run at (empty before the first).
	SearchesRefused    uint64                    `json:"searches-refused"`
	SearchLinesSkipped uint64                    `json:"search-lines-skipped"`
	SearchPriority     string                    `json:"search-priority,omitempty"`
	// Workers that stopped and were started again since the service started, and how the last
	// stopped (Go's exec words, as "signal: bad system call"). Started is the running worker's start.
	// UptimeMS is how long the running worker has run by its own monotonic clock: the
	// restart alarm is timed by it, not by Started against the core's wall clock.
	// WorkerMemoryLimit is the address space the worker may map, in bytes.
	WorkerMemoryLimit uint64 `json:"worker-memory-limit"`
	UptimeMS       uint64 `json:"uptime-ms"`
	WorkerRestarts uint64 `json:"worker-restarts"`
	WorkerLastExit string `json:"worker-last-exit,omitempty"`
	Actions            map[string]map[string]any `json:"actions"`
	Rules              map[string]uint64         `json:"rules"`
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}
