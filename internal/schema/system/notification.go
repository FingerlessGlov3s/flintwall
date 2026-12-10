package system

import (
	"net"
	"net/mail"
	"net/netip"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/schema"
)

// NotificationPath is /system/notification.
const NotificationPath = "/system/notification"

var mailAddr = sample(schema.Canonical(254, func(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || strings.ContainsAny(s, "\r\n<>") || a.Name != "" || !strings.Contains(a.Address, "@") {
		return "", errMail
	}
	return a.Address, nil
}), "ops@example.net")

type mailErr struct{}

func (mailErr) Error() string {
	return "E-NOTIFY-1: must be an email address such as ops@example.net"
}

var errMail = mailErr{}

var mailHost = schema.Matching(253, `^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|[0-9a-fA-F:.]+)$`,
	"must be a host name or an IP address")

// Notification is /system/notification: where alarms go by mail.
var Notification = schema.Object{
	Path: NotificationPath, Title: "Notifications", Kind: schema.Collection, Key: "name",
	Help: "Alarms by mail. Each destination chooses alarms by severity and by source. A source that flaps sends one message per digest window, and mail waits in a queue through an outage. The SNMP trap for alarms is in /system/snmp.",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a name: letters, digits, dots, dashes and underscores"), Required: true, Impact: live, Group: "Destination", Help: "The destination's name. It heads the subject."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: "Destination", Help: "Keep the destination and send it nothing."},
		{Name: "server", Type: mailHost, Required: true, Impact: live, Group: "Server", Help: "The mail server, by host name or address. A name is resolved when sending."},
		{Name: "port", Type: schema.Int(1, 65535), Default: 587, Impact: live, Group: "Server", Help: "The mail server's port. 587 is the usual port for starttls, 465 for tls, 25 for none."},
		{Name: "security", Type: schema.Enum("tls", "starttls", "none"), Default: "starttls", Impact: live, Group: "Server", Help: "tls is TLS from the first byte, starttls upgrades the connection and refuses to send if the server does not offer it, none sends in the clear."},
		{Name: "check-certificate", Type: schema.Bool, Default: true, Impact: live, Group: "Server", Help: "Check the server's certificate against the system's authorities and the server's name."},
		{Name: "user", Type: schema.String(128), Impact: live, Group: "Server", Help: "The account to log in with. Empty sends without logging in."},
		{Name: "password", Type: schema.SecretType{}, Impact: live, Group: "Server", Help: "The account's password, write-only. Stored encrypted."},
		{Name: "src-address", Type: schema.IP, Impact: live, Group: "Server", Help: "The address to connect from, one of the box's own, of the server's family."},
		{Name: "allow-local", Type: schema.Bool, Default: false, Impact: live, Group: "Server", Help: "Allow mail to go to a server on the box itself: loopback or one of its own addresses. Off refuses it, whether the server is an address or a name that resolves to one."},
		{Name: "from", Type: mailAddr, Required: true, Impact: live, Group: "Message", Help: "The address the mail comes from, as the recipient sees it. The server may require it to match the account."},
		{Name: "to", Type: schema.List(mailAddr, 20), Required: true, Impact: live, Group: "Message", Help: "The addresses the mail goes to, up to 20."},
		{Name: "min-severity", Type: schema.Enum("info", "warning", "error", "critical"), Default: "warning", Impact: live, Group: "Filter", Help: "The least serious alarm to send."},
		{Name: "sources", Type: schema.List(schema.String(32), 32), Impact: live, Group: "Filter", Help: "The parts of the box to send alarms from, such as disk or clock. Empty is all of them."},
		{Name: "digest", Type: schema.Duration(0, time.Hour), Default: "5m", Impact: live, Group: "Filter", Help: "Messages within this window are joined into one, and an alarm that came and went inside it is not sent. 0s sends each at once."},
	},
	Status: []schema.StatusField{
		{Name: "queued", Type: schema.Gauge("count"), Help: "Messages waiting to be sent."},
		{Name: "last-sent", Type: schema.String(64), Help: "When one last went."},
		{Name: "last-error", Type: schema.FromNetwork(schema.String(512)), Help: "Why the last try failed, until one works."},
		{Name: "dropped", Type: schema.Counter("count"), Help: "Messages thrown away because the queue was full."},
	},
	Actions: []schema.Action{
		{Name: "test", Scope: schema.ScopeEither, Help: "Sends one test message now, with this destination's settings, and answers with what happened.", Args: []schema.Field{
			{Name: "name", Type: schema.String(64), Help: "The destination. Empty is each."},
		}},
	},
	Validate: func(c *schema.RowCheck) {
		sources := alarm.Sources()
		for _, s := range c.Get("sources").Items() {
			ok := false
			for _, k := range sources {
				ok = ok || k == s.Str()
			}
			if !ok {
				c.Error("E-NOTIFY-3", "sources", "unknown", s.Str()+" is not a source of alarms: "+strings.Join(sources, ", "))
			}
		}
		if src := c.Get("src-address").Str(); src != "" {
			srv := c.Get("server").Str()
			if a, err := netip.ParseAddr(src); err == nil {
				if sa, err := netip.ParseAddr(srv); err == nil && sa.Is4() != a.Unmap().Is4() {
					c.Error("E-NOTIFY-2", "src-address", "family", "src-address is of another family than the server's address")
				}
			}
			_ = net.IPv4len
		}
		if c.Get("security").Str() == "none" {
			c.Warn("W-NOTIFY-1", "security", "cleartext", "the mail, and the password if there is one, cross the network unencrypted")
		}
		if c.Get("user").Str() != "" && c.Get("password").IsZero() {
			c.Notice("N-NOTIFY-1", "password", "empty", "a user is set and no password: the server will be asked to log in with an empty one")
		}
	},
}
