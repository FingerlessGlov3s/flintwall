package system

import "flintwall.org/flintwall/internal/schema"

// An action's type decides which of its settings mean anything.
func init() {
	schema.WhenIs(&TriggerAction, "type", []any{"enable", "disable"}, "object")
	schema.WhenIs(&TriggerAction, "type", []any{"webhook"}, "url", "allow-http", "method", "headers", "auth", "hmac-secret", "body", "content-type",
		"timeout", "retry-for", "verify-tls")
	schema.WhenIs(&TriggerAction, "type", []any{"log", "alarm"}, "message")
	schema.WhenIs(&TriggerAction, "type", []any{"log"}, "level")
	schema.WhenIs(&TriggerAction, "type", []any{"kill-connections"}, "connection-match")
	schema.WhenIs(&TriggerAction, "type", []any{"addon-event"}, "event")
}
