package replica

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// What update-pair needs of the pair's channel (A-1396 to A-1398, step 8 of the update flow): the
// release file sent to the peer over a second TLS connection, so the heartbeats on the first are not
// starved by a few hundred megabytes; and a request to the peer to install it, or to go back,
// answered on the first. Both use the pair's pinned certificates and nothing else.

// PeerUpdater is what the peer's side does for update-pair. The update subsystem is it.
type PeerUpdater interface {
	// Held says how many bytes of the named file are already here, for a transfer to resume from.
	Held(name string, size int64, sha string) (int64, error)
	// Accept takes the rest of the file from offset, from r, and checks it whole against sha. It has
	// not trusted the sender's verification: the release is verified again by the install.
	Accept(name string, size int64, sha string, offset int64, r io.Reader) error
	// Install installs the named, received file, with its own preflight, arming and reboot, and
	// answers with the preflight rows once the box is armed, or why it is not.
	// acks are the acknowledgements update-pair was given for the peer's preflight, such as no-watchdog.
	Install(ctx context.Context, name, sha, version, by string, acks []string) (rows []string, err error)
	// Revert goes back to the version before the one installed.
	Revert(ctx context.Context, by string) error
}

// maxUpdateFile bounds a release file received over the channel: the staging quota.
const maxUpdateFile = 1 << 30

// update request timeouts: preflight, extraction and migration take minutes.
const (
	installTimeout = 45 * time.Minute
	revertTimeout  = 10 * time.Minute
)

type fileHeader struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type fileReply struct {
	OK     bool   `json:"ok"`
	Offset int64  `json:"offset,omitempty"`
	Error  string `json:"error,omitempty"`
}

// SendFile sends a release file to the peer over a second TLS connection, resuming from what the peer
// already holds, at most rate bits a second (0 is unlimited). open returns the file from an offset.
func (r *Replicator) SendFile(ctx context.Context, name string, size int64, sha string, rate int64, open func(offset int64) (io.ReadCloser, error)) error {
	s := r.settings()
	raw, err := r.o.Dial(ctx, hostPort(s.peer, s.port))
	if err != nil {
		return fmt.Errorf("the peer can't be reached for the file: %w", err)
	}
	conn := tls.Client(raw, r.tls(s))
	defer conn.Close()
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("the peer was refused for the file: %w", err)
	}
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	br := bufio.NewReader(conn)
	conn.SetDeadline(r.o.Now().Add(30 * time.Second))
	if err := json.NewEncoder(conn).Encode(fileHeader{Type: "update-file", Name: name, Size: size, SHA256: sha}); err != nil {
		return err
	}
	var rep fileReply
	line, err := br.ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &rep) != nil {
		return fmt.Errorf("the peer did not answer the file's header: %v", err)
	}
	if !rep.OK {
		return fmt.Errorf("the peer refused the file: %s", rep.Error)
	}
	if rep.Offset < 0 || rep.Offset > size {
		return fmt.Errorf("the peer holds %d bytes of a file of %d", rep.Offset, size)
	}
	src, err := open(rep.Offset)
	if err != nil {
		return err
	}
	defer src.Close()
	conn.SetDeadline(time.Time{})
	lim := &sendLimiter{bps: rate / 8, now: time.Now}
	buf := make([]byte, 64<<10)
	sent := rep.Offset
	for sent < size {
		n, rerr := src.Read(buf)
		if n > 0 {
			if int64(n) > size-sent {
				n = int(size - sent)
			}
			conn.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			if _, err := conn.Write(buf[:n]); err != nil {
				return fmt.Errorf("sending the file stopped at %d of %d bytes: %w", sent, size, err)
			}
			sent += int64(n)
			lim.wait(ctx, int64(n))
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && sent == size {
				break
			}
			if errors.Is(rerr, io.EOF) {
				return fmt.Errorf("the file ended at %d of %d bytes", sent, size)
			}
			return rerr
		}
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
	line, err = br.ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &rep) != nil {
		return fmt.Errorf("the peer did not say whether it took the file: %v", err)
	}
	if !rep.OK {
		return fmt.Errorf("the peer did not take the file: %s", rep.Error)
	}
	return nil
}

type sendLimiter struct {
	bps  int64
	now  func() time.Time
	next time.Time
}

func (l *sendLimiter) wait(ctx context.Context, n int64) {
	if l.bps <= 0 {
		return
	}
	now := l.now()
	if l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(time.Duration(float64(n) / float64(l.bps) * float64(time.Second)))
	if d := l.next.Sub(now); d > 50*time.Millisecond {
		sleep(ctx, d)
	}
}

// receiveFile is the peer's end: it tells the sender where to resume from, takes the rest, and says
// whether it was whole and right.
func (r *Replicator) receiveFile(conn net.Conn, br *bufio.Reader, h fileHeader) {
	reply := func(rep fileReply) {
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_ = json.NewEncoder(conn).Encode(rep)
	}
	u := r.o.Updater
	switch {
	case u == nil:
		reply(fileReply{Error: "this box takes no update files"})
		return
	case h.Size <= 0 || h.Size > maxUpdateFile:
		reply(fileReply{Error: fmt.Sprintf("a file of %d bytes is outside 1 to %d", h.Size, int64(maxUpdateFile))})
		return
	}
	held, err := u.Held(h.Name, h.Size, h.SHA256)
	if err != nil {
		reply(fileReply{Error: err.Error()})
		return
	}
	reply(fileReply{OK: true, Offset: held})
	conn.SetReadDeadline(time.Time{})
	body := io.LimitReader(idleBody{conn, br}, h.Size-held)
	if err := u.Accept(h.Name, h.Size, h.SHA256, held, body); err != nil {
		r.o.Log.Warn("ha replicator: an update file was not taken", "name", h.Name, "err", err)
		reply(fileReply{Error: err.Error()})
		return
	}
	reply(fileReply{OK: true})
}

// idleBody reads a file with a deadline on each read, so a sender that stops is dropped.
type idleBody struct {
	c net.Conn
	r *bufio.Reader
}

func (i idleBody) Read(p []byte) (int, error) {
	i.c.SetReadDeadline(time.Now().Add(2 * time.Minute))
	return i.r.Read(p)
}

// requests: the main channel's update-install and update-revert, each answered with an ack by id.
type updateWaiters struct {
	mu   sync.Mutex
	next int
	wait map[int]chan Msg
}

func (w *updateWaiters) register() (int, chan Msg) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.wait == nil {
		w.wait = map[int]chan Msg{}
	}
	w.next++
	ch := make(chan Msg, 1)
	w.wait[w.next] = ch
	return w.next, ch
}

func (w *updateWaiters) done(id int) {
	w.mu.Lock()
	delete(w.wait, id)
	w.mu.Unlock()
}

func (w *updateWaiters) deliver(m Msg) {
	w.mu.Lock()
	ch := w.wait[m.Seq]
	w.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

func (r *Replicator) request(ctx context.Context, m Msg, timeout time.Duration) (Msg, error) {
	id, ch := r.upd.register()
	defer r.upd.done(id)
	m.Seq = id
	select {
	case r.out <- m:
	case <-time.After(10 * time.Second):
		return Msg{}, errors.New("the link to the peer is down or busy")
	case <-ctx.Done():
		return Msg{}, ctx.Err()
	}
	select {
	case a := <-ch:
		if !a.OK {
			return a, errors.New(a.Error)
		}
		return a, nil
	case <-time.After(timeout):
		return Msg{}, fmt.Errorf("the peer did not answer within %s", timeout)
	case <-ctx.Done():
		return Msg{}, ctx.Err()
	}
}

// PeerInstall asks the peer to install a file it holds, and returns its preflight rows.
func (r *Replicator) PeerInstall(ctx context.Context, name, sha, version, by string, acks []string) ([]string, error) {
	a, err := r.request(ctx, Msg{Type: "update-install", Name: name, Digest: sha, Version: version, Author: by, UpdateAcks: acks}, installTimeout)
	return a.Rows, err
}

// PeerRevert asks the peer to go back to the version before.
func (r *Replicator) PeerRevert(ctx context.Context, by string) error {
	_, err := r.request(ctx, Msg{Type: "update-revert", Author: by}, revertTimeout)
	return err
}

// answerUpdate runs the peer's side of a request off the receive loop, which a long install must not
// hold, and queues the ack.
func (r *Replicator) answerUpdate(ctx context.Context, m Msg) {
	ack := Msg{Type: m.Type + "-ack", Seq: m.Seq}
	u := r.o.Updater
	go func() {
		switch {
		case u == nil:
			ack.Error = "this box takes no update requests"
		case m.Type == "update-install":
			rows, err := u.Install(ctx, m.Name, m.Digest, m.Version, m.Author, m.UpdateAcks)
			ack.Rows = rows
			if err != nil {
				ack.Error = err.Error()
			} else {
				ack.OK = true
			}
		case m.Type == "update-revert":
			if err := u.Revert(ctx, m.Author); err != nil {
				ack.Error = err.Error()
			} else {
				ack.OK = true
			}
		}
		r.queue(ack)
	}()
}

// firstLine reads the connection's first line, up to a limit, so a connection that begins with a file
// header is told apart from the heartbeat stream.
func firstLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for len(line) < 64<<10 {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
	return line, errors.New("the first line is too long")
}

// PeerRunning is the release the peer runs and what its update is doing, from its last heartbeat, and
// whether that heartbeat is recent.
func (r *Replicator) PeerRunning() (version, state string, reachable bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peerAt.IsZero() || r.o.Now().Sub(r.peerAt) > 3*time.Second {
		return "", "", false
	}
	return r.peer.Running, r.peer.UpdateState, true
}
