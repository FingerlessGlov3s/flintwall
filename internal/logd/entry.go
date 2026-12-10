// Package logd is flintwall-logd: the process that owns /dev/log, /dev/kmsg and the firewall's NFLOG
// group, routes every message by topic and severity to memory, disk and remote actions, and keeps
// doing so with the core stopped (A-302). The core gives it its config over a local socket, and reads
// from it. See docs/spec/10-observability.md and /system/logging in docs/spec/settings/system.md.
package logd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Severity is a syslog level, 0 (emerg) to 7 (debug).
type Severity int

// Severities, by their syslog names.
const (
	Emerg Severity = iota
	Alert
	Crit
	Err
	Warning
	Notice
	Info
	Debug
)

// SeverityNames are the eight syslog levels, in order.
var SeverityNames = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(SeverityNames) {
		return "info"
	}
	return SeverityNames[s]
}

// ParseSeverity reads a level's name. "warn", "error" and "panic" are what other programs write.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(s) {
	case "warn":
		return Warning, true
	case "error":
		return Err, true
	case "panic":
		return Emerg, true
	}
	for i, n := range SeverityNames {
		if n == strings.ToLower(s) {
			return Severity(i), true
		}
	}
	return Info, false
}

// MarshalJSON writes the name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON takes the name or the number.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var name string
	if json.Unmarshal(b, &name) == nil {
		v, ok := ParseSeverity(name)
		if !ok {
			return fmt.Errorf("unknown severity %q", name)
		}
		*s = v
		return nil
	}
	var n int
	if err := json.Unmarshal(b, &n); err != nil || n < 0 || n > 7 {
		return fmt.Errorf("a severity is a name or 0 to 7")
	}
	*s = Severity(n)
	return nil
}

// FacilityNames are syslog's facilities, by number.
var FacilityNames = []string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
	"authpriv", "ftp", "ntp", "security", "console", "solaris-cron", "local0", "local1", "local2", "local3",
	"local4", "local5", "local6", "local7"}

// ParseFacility reads a facility's name.
func ParseFacility(s string) (int, bool) {
	for i, n := range FacilityNames {
		if n == s {
			return i, true
		}
	}
	return 0, false
}

// FacilityName names a facility's number.
func FacilityName(n int) string {
	if n < 0 || n >= len(FacilityNames) {
		return "user"
	}
	return FacilityNames[n]
}

// Topics are what rules route by. system.md's table lists where each comes from.
var Topics = []string{"firewall", "system", "auth", "config", "commit", "addon", "connection", "ppp", "dhcp-client",
	"l2tp", "interface", "wireguard", "bgp", "ospf", "routing", "trigger", "ha", "update", "dhcp", "dns", "ntp",
	"snmp", "disk", "certificate", "backup", "tool", "container", "logging", "alarm"}

// KnownTopic says whether a topic is one of those.
func KnownTopic(t string) bool {
	for _, x := range Topics {
		if x == t {
			return true
		}
	}
	return false
}

// Field is one key and value an entry carries, in the order it was given: the firewall's line is
// read by tools that expect its fields in a fixed order.
type Field struct{ K, V string }

// Fields keeps its order in JSON, as an object.
type Fields []Field

// MarshalJSON writes an object, in order.
func (f Fields) MarshalJSON() ([]byte, error) {
	return f.appendJSON(make([]byte, 0, 64*len(f)+2)), nil
}

// appendJSON is MarshalJSON's, appended to b.
func (f Fields) appendJSON(b []byte) []byte {
	b = append(b, '{')
	for i, kv := range f {
		if i > 0 {
			b = append(b, ',')
		}
		b = AppendJSONString(b, kv.K)
		b = append(b, ':')
		b = AppendJSONString(b, kv.V)
	}
	return append(b, '}')
}

// AppendJSONString is json.Marshal of a string, byte for byte, appended to b. Plain printable ASCII,
// which is nearly every field, is quoted as it is; anything else goes through encoding/json, which
// escapes what it must and what it chooses to (<, > and &). A record's fields are many, and this was
// most of the cost of sending them to logd.
func AppendJSONString(b []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			q, _ := json.Marshal(s)
			return append(b, q...)
		}
	}
	b = append(b, '"')
	b = append(b, s...)
	return append(b, '"')
}

// UnmarshalJSON reads an object, keeping its order.
func (f *Fields) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t == nil {
		*f = nil
		return nil
	}
	if t != json.Delim('{') {
		return fmt.Errorf("fields must be an object")
	}
	var out Fields
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return err
		}
		var v any
		if err := d.Decode(&v); err != nil {
			return err
		}
		ks, _ := k.(string)
		switch x := v.(type) {
		case string:
			out = append(out, Field{ks, x})
		case nil:
			out = append(out, Field{ks, ""})
		default:
			raw, _ := json.Marshal(x)
			out = append(out, Field{ks, string(raw)})
		}
	}
	*f = out
	return nil
}

// Get returns a field's value.
func (f Fields) Get(k string) string {
	for _, kv := range f {
		if kv.K == k {
			return kv.V
		}
	}
	return ""
}

// Entry is one message, as every action sees it.
type Entry struct {
	// ID is logd's own number for it, unique and increasing across restarts.
	ID   uint64    `json:"id"`
	Time time.Time `json:"time"`
	// Source is where it came in: syslog (/dev/log), kernel (/dev/kmsg), nflog, core, or logd itself.
	Source   string   `json:"source"`
	Topic    string   `json:"topic"`
	Severity Severity `json:"severity"`
	Facility int      `json:"facility"`
	// Host is set when the message names another host. Empty is this box.
	Host    string `json:"host,omitempty"`
	Program string `json:"program,omitempty"`
	PID     int    `json:"pid,omitempty"`
	// UID is the sender's real user, from the socket's credentials, so a tag can't be forged. Nil when
	// unknown.
	UID     *int   `json:"uid,omitempty"`
	Object  string `json:"object,omitempty"`
	Event   string `json:"event,omitempty"`
	Message string `json:"message"`
	Fields  Fields `json:"fields,omitempty"`
}

// Text is the message as one line: its message, then its fields as key=value.
func (e *Entry) Text() string {
	if len(e.Fields) == 0 {
		return e.Message
	}
	var b strings.Builder
	b.WriteString(e.Message)
	for _, kv := range e.Fields {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(kv.K)
		b.WriteByte('=')
		b.WriteString(quoteValue(kv.V))
	}
	return b.String()
}

// quoteValue leaves a plain value as it is, and quotes one with spaces, quotes or an equals sign.
func quoteValue(v string) string { return QuoteValue(v) }

// QuoteValue is quoteValue for the log's other readers (the API's rows), so a value reads back the same
// everywhere: key=value pairs split on spaces, and a value with a space, a quote or an equals sign is
// quoted.
func QuoteValue(v string) string {
	if v != "" && !strings.ContainsAny(v, " \"=\t\n\\") {
		return v
	}
	return strconv.Quote(v)
}

// sanitize keeps a line on one line, as every format here is line-based or length-counted, and a
// newline in a message would start a forged one in a file or a collector.
func sanitize(s string) string {
	if !strings.ContainsAny(s, "\n\r\x00") {
		return s
	}
	r := strings.NewReplacer("\n", "\\n", "\r", "\\r", "\x00", "")
	return r.Replace(s)
}
