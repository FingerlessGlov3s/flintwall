// Package system declares the /system config area.
package system

import "flintwall.org/flintwall/internal/schema"

// Identity is the router's name. It's node-specific: an HA pair has two names.
var Identity = schema.Object{
	Path:  "/system/identity",
	Title: "Identity",
	Help:  "The router's name, which appears in the CLI prompt, syslog, SNMP, DHCP client hostname and LLDP.",
	Kind:  schema.Singleton,
	Fields: []schema.Field{
		{
			Name:         "name",
			Type:         schema.Label,
			Default:      "flintwall",
			Impact:       schema.Live,
			NodeSpecific: true,
			Group:        "General",
			Help:         "The name of this box: a DNS label of 1 to 63 characters.",
		},
	},
}

// Drift is what's different between the kernel and the config: both what the reconciler
// restored or can't restore, and things it doesn't own, which it leaves alone.
var Drift = schema.Object{
	Path:  "/system/drift",
	Title: "Drift",
	Help:  "Differences between the kernel and the config. Read from the reconciler, never stored.",
	Kind:  schema.Collection,
	View:  true,
	Status: []schema.StatusField{
		{Name: "object", Type: schema.String(256), Help: "What differs: the kernel setting or object that does not match the configuration."},
		{Name: "expected", Type: schema.String(256), Help: "What the running configuration says it should be."},
		{Name: "actual", Type: schema.String(256), Help: "What the kernel has now."},
		{Name: "owner", Type: schema.String(64), Help: "The subsystem that reports it, or external for something Flintwall doesn't own."},
		{Name: "since", Type: schema.Time, Help: "When it was first seen."},
	},
	Actions: []schema.Action{{Name: "repair", Scope: schema.ScopeObject, Help: "Reapplies desired state now. A subsystem that fails doesn't stop the rest: the answer lists each failure, and each part skipped because it follows one, and the reconcile alarm says the same."}},
}
