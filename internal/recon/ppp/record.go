package ppp

import (
	"time"
)

// HistoryLimit is how many sessions each client keeps, until /system/logging/settings has its
// session-history setting.
const HistoryLimit = 1000

// Session is one row of a client's history.
type Session struct {
	Client         string    `json:"client"`
	Started        time.Time `json:"started"`
	Ended          time.Time `json:"ended,omitzero"`
	DownBefore     string    `json:"down-before,omitempty"`
	EndReason      string    `json:"end-reason,omitempty"`
	ExitStatus     string    `json:"exit-status,omitempty"`
	LocalAddress   string    `json:"local-address,omitempty"`
	RemoteAddress  string    `json:"remote-address,omitempty"`
	LocalIfID      string    `json:"local-ipv6-interface-id,omitempty"`
	Prefix         string    `json:"prefix,omitempty"`
	ACName         string    `json:"ac-name,omitempty"`
	ACMAC          string    `json:"ac-mac,omitempty"`
	ServiceName    string    `json:"service-name,omitempty"`
	SessionID      int       `json:"session-id,omitempty"`
	AuthMethod     string    `json:"auth-method,omitempty"`
	MTU            int       `json:"mtu,omitempty"`
	MRU            int       `json:"mru,omitempty"`
	RxByte         uint64    `json:"rx-byte,omitempty"`
	TxByte         uint64    `json:"tx-byte,omitempty"`
	AttemptsBefore int       `json:"attempts-before"`
	FirstFailure   string    `json:"first-failure-reason,omitempty"`
	// L2TP's.
	PeerHostName string `json:"peer-host-name,omitempty"`
	PeerAddress  string `json:"peer-address,omitempty"`
	PeerPort     int    `json:"peer-port,omitempty"`
	ResultCode   string `json:"result-code,omitempty"`
}

// ClientRec is what's kept of one client on the state dataset.
type ClientRec struct {
	Name    string    `json:"name"`
	Path    string    `json:"path,omitempty"`
	History []Session `json:"history,omitempty"`
	// Current is the session up now, or nil.
	Current *Session `json:"current,omitempty"`
	// Pid is the pppd running for this client, and Restart what it was started with, so a
	// restarted core takes it over rather than starting another.
	Pid     int    `json:"pid,omitempty"`
	Restart string `json:"restart,omitempty"`
	// Att is what the pppd's log has said so far, and LogOffset how far into the log that is. A
	// core that takes over a running pppd starts from these, as the log's top, with the
	// negotiation in it, is given back as it grows.
	Att       *AttemptSnap `json:"attempt,omitempty"`
	LogOffset int64        `json:"log-offset,omitempty"`
	// Env is what the hooks said of the session up now.
	Env map[string]string `json:"env,omitempty"`
	// DownSince is when the last session ended, for down-before.
	DownSince        time.Time `json:"down-since,omitzero"`
	LastDisconnect   string    `json:"last-disconnect-reason,omitempty"`
	LastDisconnectAt time.Time `json:"last-disconnect-at,omitzero"`
	LastFailure      string    `json:"last-failure-reason,omitempty"`
	LastExit         string    `json:"last-exit-status,omitempty"`
	LastDuration     string    `json:"last-session-duration,omitempty"`
	LastDownFor      string    `json:"last-down-for,omitempty"`
	AttemptsBefore   int       `json:"attempts-before,omitempty"`
	FirstFailure     string    `json:"first-failure-reason,omitempty"`
}

// Record is every client's, by row id.
type Record struct {
	Clients map[string]*ClientRec `json:"clients"`
}

func (r *Record) client(id, name string) *ClientRec {
	if r.Clients == nil {
		r.Clients = map[string]*ClientRec{}
	}
	c := r.Clients[id]
	if c == nil {
		c = &ClientRec{Name: name}
		r.Clients[id] = c
	}
	if name != "" {
		c.Name = name
	}
	return c
}

// endSession closes the current session into the history, keeping the limit.
func (c *ClientRec) endSession(at time.Time, reason, exit string) *Session {
	s := c.Current
	if s == nil {
		return nil
	}
	s.Ended, s.EndReason, s.ExitStatus = at, reason, exit
	c.History = append(c.History, *s)
	if over := len(c.History) - HistoryLimit; over > 0 {
		c.History = append([]Session(nil), c.History[over:]...)
	}
	c.Current = nil
	c.DownSince = at
	c.LastDisconnect, c.LastDisconnectAt = reason, at
	c.LastDuration = Dur(at.Sub(s.Started))
	return s
}

// Dur prints a duration in whole seconds.
func Dur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return d.Truncate(time.Second).String()
}
