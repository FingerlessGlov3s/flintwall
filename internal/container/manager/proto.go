package manager

import (
	"bufio"
	"encoding/json"
	"net"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
)

// The wire's types are ctl's, which the core shares without importing the supervisor.
type (
	Request  = ctl.Request
	Response = ctl.Response
	Status   = ctl.Status
	Client   = ctl.Client
)

// SocketPath is where the manager listens.
const SocketPath = ctl.SocketPath

// Extra handles the ops that aren't the supervisor's: images, registries, secrets and logs.
type Extra func(Request) (any, error)

// Serve answers requests on l until it's closed.
func (m *Manager) Serve(l net.Listener, extra Extra) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go m.serveConn(conn, extra)
	}
}

func (m *Manager) serveConn(conn net.Conn, extra Extra) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	enc := json.NewEncoder(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var req Request
		var resp Response
		if err := json.Unmarshal(line, &req); err != nil {
			resp.Error = "bad request: " + err.Error()
		} else {
			resp = m.handle(req, extra)
		}
		if enc.Encode(resp) != nil {
			return
		}
	}
}

func (m *Manager) handle(req Request, extra Extra) Response {
	switch req.Op {
	case "apply":
		m.Apply(req.Containers, req.Boot)
		return Response{OK: true, Statuses: m.Statuses()}
	case "hold":
		m.Hold()
		return Response{OK: true, Statuses: m.Statuses()}
	case "settle":
		m.Settle()
		return Response{OK: true, Statuses: m.Statuses()}
	case "pending":
		m.Pending()
		return Response{OK: true}
	case "net-ready":
		m.NetReady(req.ID)
		return Response{OK: true}
	case "action":
		if err := m.Action(req.ID, req.Action); err != nil {
			return Response{Error: err.Error()}
		}
		return Response{OK: true, Statuses: m.Statuses()}
	case "status":
		run, queued := m.Pulls.Counts()
		return Response{OK: true, Statuses: m.Statuses(), PullsRunning: run, PullsQueued: queued}
	}
	if extra == nil {
		return Response{Error: "unknown op " + req.Op}
	}
	v, err := extra(req)
	if err != nil {
		return Response{Error: err.Error()}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return Response{Error: err.Error()}
	}
	return Response{OK: true, Result: b}
}
