package commit

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"regexp"
	"strconv"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// A download ticket lets the session or token that ran an action fetch the file the action made,
// from /rest/download/<ticket>, as a stream (A-3499). Tickets are kept in memory, last ten minutes,
// start three downloads at the most and are for their owner only.
const (
	downloadTicketLife   = 10 * time.Minute
	downloadTicketStarts = 3
	maxDownloadTickets   = 256
)

// ErrNoDownload is a ticket that is not there, is expired, used up, or belongs to someone else.
var ErrNoDownload = errors.New("no such download")

type downloadTicket struct {
	file    *recon.File
	owner   string
	user    string
	session string
	expires time.Duration // on the engine's elapsed clock
	starts  int
}

type downloadStore struct {
	mu sync.Mutex
	m  map[string]*downloadTicket
}

var downloadNameRE = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// DownloadName holds a file name to letters, digits, dot, dash and underscore, at most 128.
func DownloadName(n string) string {
	n = downloadNameRE.ReplaceAllString(n, "_")
	if len(n) > 128 {
		n = n[:128]
	}
	if n == "" || n == "." || n == ".." {
		n = "download"
	}
	return n
}

// downloadOwner is who a ticket is for: the session, else the token, else the user on a peer
// socket.
func downloadOwner(a Actor) string {
	switch {
	case a.Session != "":
		return "session:" + a.Session
	case a.Token != "":
		return "token:" + a.User + ":" + a.Token
	}
	return "user:" + a.User
}

// registerDownload files a ticket for a file and returns what the answer says of it.
func (e *Engine) registerDownload(a Actor, f *recon.File) (map[string]any, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(raw[:])
	ct := f.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	cp := *f
	cp.Name, cp.ContentType = DownloadName(f.Name), ct
	now := e.elapsed()
	s := &e.downloads
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*downloadTicket{}
	}
	for k, t := range s.m {
		if t.expires <= now {
			delete(s.m, k)
		}
	}
	if len(s.m) >= maxDownloadTickets {
		return nil, errors.New("too many downloads are waiting to be fetched: fetch or wait for them")
	}
	s.m[id] = &downloadTicket{file: &cp, owner: downloadOwner(a), user: a.User, session: a.Session, expires: now + downloadTicketLife}
	out := map[string]any{
		"name": cp.Name, "size": cp.Size, "sha256": cp.SHA256, "content-type": ct,
		"href":    "/rest/download/" + id,
		"expires": e.now().Add(downloadTicketLife).UTC().Format(time.RFC3339),
	}
	return out, nil
}

// TakeDownload gives the file of a ticket to the actor it was made for, and counts a start. A session
// that has ended no longer has its tickets.
func (e *Engine) TakeDownload(a Actor, id string) (*recon.File, error) {
	now := e.elapsed()
	s := &e.downloads
	s.mu.Lock()
	t := s.m[id]
	if t != nil && (t.expires <= now || t.owner != downloadOwner(a) || t.starts >= downloadTicketStarts) {
		t = nil
	}
	if t != nil && t.session != "" && !e.SessionValid(t.user, t.session) {
		delete(s.m, id)
		t = nil
	}
	if t != nil {
		t.starts++
	}
	s.mu.Unlock()
	if t == nil {
		return nil, ErrNoDownload
	}
	return t.file, nil
}

// AuditDownload records how a download ended, in the audit log.
func (e *Engine) AuditDownload(a Actor, name string, size, sent int64, outcome string) {
	en := a.entry("file.download")
	en.Path, en.Result = "/rest/download", outcome
	en.Detail = name + ", " + strconv.FormatInt(size, 10) + " bytes, " + strconv.FormatInt(sent, 10) + " sent"
	e.mustAudit(en)
}
