package iface

import "flintwall.org/flintwall/internal/schema"

// A bond's mode decides which of its settings mean anything. Validate refuses the others with a code
// of its own, so these are for the forms.
func init() {
	schema.WhenIsOwn(&Bond, "mode", []any{"802.3ad"}, "lacp-rate", "lacp-mode", "ad-select", "lacp-system-id", "lacp-system-priority", "lacp-strict",
		"member-actor-port-prio", "lacp-user-key", "coupled-control", "broadcast-neighbor")
	schema.WhenIsOwn(&Bond, "mode", []any{"active-backup", "balance-tlb", "balance-alb"}, "primary", "member-prio")
	schema.WhenIsOwn(&Bond, "mode", []any{"balance-rr"}, "packets-per-slave")
	schema.WhenIsOwn(&Bond, "mode", []any{"balance-tlb", "balance-alb"}, "tlb-dynamic-lb", "lp-interval")
}
