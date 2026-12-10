// Package ctl is the wire between the core and flintwall-ctr: one JSON request a line on a private
// unix socket, mode 0600, owned by root, and one JSON response a line. It's the manager's only
// interface. The core imports this and nothing else of the manager's (A-680).
package ctl

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"flintwall.org/flintwall/internal/container/spec"
)

// SocketPath is where the manager listens.
const SocketPath = "/run/flintwall/ctr/manager.sock"

// Request is one call.
type Request struct {
	Op         string           `json:"op"` // apply, net-ready, action, status, secrets, pull, load, test, logs, remove
	Containers []spec.Container `json:"containers,omitempty"`
	Boot       bool             `json:"boot,omitempty"`
	ID         string           `json:"id,omitempty"`
	Action     string           `json:"action,omitempty"`
	Args       map[string]any   `json:"args,omitempty"`
	// Wait is how long the core waits for the answer, when longer than the client's own: a pull
	// may take its pull-timeout, and the core gave up after 30 s while the manager carried on.
	Wait time.Duration `json:"-"`
}

// Response is its answer.
type Response struct {
	OK       bool            `json:"ok"`
	Error    string          `json:"error,omitempty"`
	Statuses []Status        `json:"statuses,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
	// PullsRunning and PullsQueued are the image pulls and loads in progress and waiting for one
	// of the two slots (A-824), in a status answer.
	PullsRunning int `json:"pulls-running,omitempty"`
	PullsQueued  int `json:"pulls-queued,omitempty"`
}

// Status is one container's, as the manager reports it.
type Status struct {
	ID          string    `json:"id"`
	State       string    `json:"state"`
	Health      string    `json:"health"`
	HealthSince time.Time `json:"health-since,omitzero"`
	StartedAt   time.Time `json:"started-at,omitzero"`
	ExitedAt    time.Time `json:"exited-at,omitzero"`
	NextRestart time.Time `json:"next-restart-at,omitzero"`
	Restarts    int       `json:"restarts"`
	ExitCode    int       `json:"last-exit-code"`
	ExitReason  string    `json:"last-exit-reason,omitempty"`
	Digest      string    `json:"image-digest,omitempty"`
	HostEnd     string    `json:"veth-interface,omitempty"`
	WaitingNet  bool      `json:"waiting-for-firewall,omitempty"`
	LastError   string    `json:"last-error,omitempty"`
	HealthOut   string    `json:"health-last-output,omitempty"`
	// Removing is a container whose row has gone and that the manager still holds: stopped, with what it
	// made kept until the commit that removed it is final (A-3166).
	Removing bool `json:"removing,omitempty"`
	// RemovingDatasets are the datasets a removal that is not final yet keeps, and destroys once it is.
	RemovingDatasets []string `json:"removing-datasets,omitempty"`
}

// Client is the core's side.
type Client struct {
	Path    string
	Timeout time.Duration
}

// Call sends one request on a fresh connection.
func (c Client) Call(req Request) (Response, error) {
	t := c.Timeout
	if t == 0 {
		t = 30 * time.Second
	}
	if req.Wait > t {
		t = req.Wait
	}
	conn, err := net.DialTimeout("unix", c.Path, t)
	if err != nil {
		return Response{}, fmt.Errorf("the container manager isn't answering: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(t))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&resp); err != nil {
		return Response{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}
