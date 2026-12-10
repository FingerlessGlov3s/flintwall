package upnp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Eventing (audit: "UPnP eventing"): off unless turned on, and then a SUBSCRIBE's callback must be
// the subscriber's own address, so the box never sends an event anywhere else (CVE-2020-12695).
// At most maxSubs subscriptions, two per device, each for at most maxTimeout.
const (
	maxSubs       = 16
	maxPerDevice  = 2
	maxTimeout    = 30 * time.Minute
	defaultExpiry = 30 * time.Minute
)

// Events holds an instance's subscriptions to WANIPConnection.
type Events struct {
	// Send delivers one event: an HTTP NOTIFY to the callback. Tests replace it.
	Send func(callback string, header http.Header, body string) error
	Now  func() time.Time

	mu   sync.Mutex
	subs map[string]*sub
}

type sub struct {
	dev      netip.Addr
	callback string
	expires  time.Time
	seq      uint32
}

func (e *Events) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// subscribe answers SUBSCRIBE (new, with CALLBACK, or a renewal, with SID) and UNSUBSCRIBE.
func (h *Handler) subscribe(w http.ResponseWriter, r *http.Request, src netip.Addr) {
	if !h.C.Eventing || h.Events == nil {
		http.Error(w, "eventing is off", http.StatusServiceUnavailable)
		return
	}
	e := h.Events
	e.mu.Lock()
	if e.subs == nil {
		e.subs = map[string]*sub{}
	}
	now := e.now()
	for id, s := range e.subs {
		if !now.Before(s.expires) {
			delete(e.subs, id)
		}
	}
	sid := r.Header.Get("SID")
	if r.Method == "UNSUBSCRIBE" {
		s, ok := e.subs[sid]
		if ok && s.dev == src {
			delete(e.subs, sid)
		}
		e.mu.Unlock()
		if !ok || s.dev != src {
			http.Error(w, "no such subscription", http.StatusPreconditionFailed)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	timeout := defaultExpiry
	if t, ok := strings.CutPrefix(r.Header.Get("TIMEOUT"), "Second-"); ok {
		if n, err := strconv.Atoi(t); err == nil && n > 0 {
			timeout = min(time.Duration(n)*time.Second, maxTimeout)
		}
	}
	if sid != "" {
		s, ok := e.subs[sid]
		if !ok || s.dev != src || r.Header.Get("CALLBACK") != "" || r.Header.Get("NT") != "" {
			e.mu.Unlock()
			http.Error(w, "no such subscription", http.StatusPreconditionFailed)
			return
		}
		s.expires = now.Add(timeout)
		e.mu.Unlock()
		writeSub(w, sid, timeout)
		return
	}
	if r.Header.Get("NT") != "upnp:event" {
		e.mu.Unlock()
		http.Error(w, "NT must be upnp:event", http.StatusPreconditionFailed)
		return
	}
	cb := callback(r.Header.Get("CALLBACK"))
	host, ok := hostOf(cb)
	if !ok || host != src {
		e.mu.Unlock()
		http.Error(w, "the callback must be the subscriber's own address", http.StatusPreconditionFailed)
		return
	}
	n := 0
	for _, s := range e.subs {
		if s.dev == src {
			n++
		}
	}
	if n >= maxPerDevice || len(e.subs) >= maxSubs {
		e.mu.Unlock()
		http.Error(w, "too many subscriptions", http.StatusServiceUnavailable)
		return
	}
	var b [16]byte
	rand.Read(b[:])
	id := "uuid:" + hex.EncodeToString(b[:])
	s := &sub{dev: src, callback: cb, expires: now.Add(timeout)}
	e.subs[id] = s
	e.mu.Unlock()
	writeSub(w, id, timeout)
	// The initial event, after the answer, as the architecture has it.
	go h.send(id, s)
}

func writeSub(w http.ResponseWriter, sid string, timeout time.Duration) {
	w.Header().Set("SID", sid)
	w.Header().Set("TIMEOUT", fmt.Sprintf("Second-%d", int(timeout.Seconds())))
	w.WriteHeader(http.StatusOK)
}

// callback is the first URL of a CALLBACK header's <...> list. Only one is ever used.
func callback(h string) string {
	h = strings.TrimSpace(h)
	if !strings.HasPrefix(h, "<") {
		return ""
	}
	end := strings.Index(h, ">")
	if end < 0 {
		return ""
	}
	return h[1:end]
}

// propertyset is the evented variables now.
func (h *Handler) propertyset(dev netip.Addr) string {
	ext, code := h.M.External()
	addr, status := "", "Disconnected"
	if code == 0 && ext.IsValid() {
		addr, status = ext.String(), "Connected"
	}
	return `<?xml version="1.0"?>` + "\n" + `<e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">` +
		`<e:property><ConnectionStatus>` + status + `</ConnectionStatus></e:property>` +
		`<e:property><ExternalIPAddress>` + addr + `</ExternalIPAddress></e:property>` +
		`<e:property><PortMappingNumberOfEntries>` + strconv.Itoa(len(h.own(dev))) + `</PortMappingNumberOfEntries></e:property>` +
		`</e:propertyset>`
}

func (h *Handler) send(id string, s *sub) {
	e := h.Events
	e.mu.Lock()
	seq := s.seq
	s.seq++
	if s.seq == 0 {
		s.seq = 1 // it wraps to 1, never 0 again
	}
	e.mu.Unlock()
	hdr := http.Header{}
	hdr.Set("Content-Type", `text/xml; charset="utf-8"`)
	hdr.Set("NT", "upnp:event")
	hdr.Set("NTS", "upnp:propchange")
	hdr.Set("SID", id)
	hdr.Set("SEQ", strconv.FormatUint(uint64(seq), 10))
	if e.Send != nil {
		e.Send(s.callback, hdr, h.propertyset(s.dev))
	}
}

// Changed sends every live subscription the variables now, as when the external address changes.
func (h *Handler) Changed() {
	if !h.C.Eventing || h.Events == nil {
		return
	}
	e := h.Events
	e.mu.Lock()
	now := e.now()
	type one struct {
		id string
		s  *sub
	}
	var live []one
	for id, s := range e.subs {
		if now.Before(s.expires) {
			live = append(live, one{id, s})
		}
	}
	e.mu.Unlock()
	for _, o := range live {
		h.send(o.id, o.s)
	}
}

// HTTPSend is Send over HTTP: a NOTIFY with a short timeout, never following a redirect.
func HTTPSend(callback string, header http.Header, body string) error {
	req, err := http.NewRequest("NOTIFY", callback, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = header
	c := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
