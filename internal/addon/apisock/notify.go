package apisock

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"time"

	tr "flintwall.org/flintwall/internal/trigger"
)

// Webhooks is the core's webhook queue, the one triggers use, sent by fw-notify as
// flintwall-notify (A-674). An addon's deliveries are keyed addon:<name>.
type Webhooks interface {
	Enqueue(d tr.Delivery) error
	Pending(key string) int
}

// Notify limits (A-717): deliveries one addon may have waiting, how long each is retried, and the
// body's size.
const (
	notifyMaxPending = 20
	notifyRetryFor   = time.Hour
	notifyTimeout    = 10 * time.Second
	notifyMaxData    = 4096
)

// NotifyBody is what an addon's webhook says: which addon and row, what happened, and the addon's
// own data, as strings.
type NotifyBody struct {
	Addon string            `json:"addon"`
	Row   string            `json:"row"`
	Event string            `json:"event"`
	Time  time.Time         `json:"time"`
	Data  map[string]string `json:"data,omitempty"`
}

// serveNotify queues a webhook to the URL an operator set in one of the addon's own rows (A-717).
// The addon names the row and the field, never the URL.
func (s *Server) serveNotify(sk *sock, w http.ResponseWriter, r *http.Request) {
	if !sk.m.Capabilities.Notify {
		http.Error(w, "this addon's manifest doesn't ask for notify", http.StatusForbidden)
		return
	}
	var body struct {
		Path  string            `json:"path"`
		Row   string            `json:"row"`
		Field string            `json:"field"`
		Event string            `json:"event"`
		Data  map[string]string `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil || body.Row == "" || body.Field == "" || body.Event == "" {
		http.Error(w, "notify: {\"path\": \"/addon/<name>/...\", \"row\": \"<id>\", \"field\": \"<url field>\", \"event\": \"...\", \"data\": {...}}", http.StatusBadRequest)
		return
	}
	size := len(body.Event)
	for k, v := range body.Data {
		size += len(k) + len(v)
	}
	if size > notifyMaxData || len(body.Event) > 64 {
		http.Error(w, "notify: the event and data are too big", http.StatusRequestEntityTooLarge)
		return
	}
	url, rowName, err := s.e.AddonNotifyURL(sk.m.Owner(), body.Path, body.Row, body.Field)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if s.Webhooks == nil {
		http.Error(w, "the box has no webhook sender", http.StatusServiceUnavailable)
		return
	}
	key := "addon:" + sk.name
	if s.Webhooks.Pending(key) >= notifyMaxPending {
		http.Error(w, "notify: too many webhooks waiting", http.StatusTooManyRequests)
		return
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	b, _ := json.Marshal(NotifyBody{Addon: sk.name, Row: rowName, Event: body.Event, Time: now.UTC(), Data: body.Data})
	d := tr.Delivery{ID: tr.NewID(), Trigger: key, Action: key + " " + body.Row, URL: url, Method: http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"}, Body: string(b),
		Created: now, Deadline: now.Add(notifyRetryFor), Next: now, Timeout: notifyTimeout}
	if err := s.Webhooks.Enqueue(d); err != nil {
		http.Error(w, "notify: "+err.Error(), http.StatusInternalServerError)
		return
	}
	keys := make([]string, 0, len(body.Data))
	for k := range body.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s.log.Info("addon webhook queued", "topic", "addon", "object", "addon:"+sk.name, "addon", sk.name, "row", rowName, "event", body.Event, "delivery", d.ID, "data", keys)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"delivery": d.ID})
}
