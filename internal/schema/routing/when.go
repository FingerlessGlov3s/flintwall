package routing

import "flintwall.org/flintwall/internal/schema"

// A health check's type decides which settings mean anything: a setting for another type is refused,
// and a form shows only the ones that apply.
func init() {
	schema.WhenIs(&Check, "type", []any{"dns"}, "dns-name", "dns-type", "dns-expect")
	schema.WhenIs(&Check, "type", []any{"http"}, "http-url-path", "http-host", "http-tls", "http-tls-verify", "http-expect-status", "http-tls-ca")
	schema.WhenIs(&Check, "type", []any{"tcp"}, "tcp-send", "tcp-expect")
	schema.WhenIs(&Check, "type", []any{"icmp"}, "packet-size")
	schema.WhenIsNot(&Check, "type", []any{"icmp"}, "port")
}
