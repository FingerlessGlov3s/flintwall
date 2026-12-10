package system

import "flintwall.org/flintwall/internal/schema"

// StaleLiteralsPath is the view of the literal addresses in the config that are inside a delegated prefix
// or equal an address a client holds now (A-3615).
const StaleLiteralsPath = "/system/addresses/stale-literals"

// StaleLiterals lists what W-ADDR-1 says at a commit, for the running config as it is now: so an operator
// can find the literals already there, which the commit warning does not say again.
var StaleLiterals = schema.Object{
	Path:  StaleLiteralsPath,
	Title: "Addresses that will go stale",
	Help:  "Literal addresses and prefixes in the running configuration that are inside a prefix delegated now, or equal an address a DHCP or PPP client holds now: each changes when the delegation or the lease does, and the setting would then point at an address the box no longer has. Each row says what to use instead. Read from the running configuration and what the box holds at this moment, never stored. Only objects the reader may read are listed.",
	Kind:  schema.Collection,
	View:  true,
	Status: []schema.StatusField{
		{Name: "object", Type: schema.String(128), Help: "The object the literal is in, such as /firewall/alias-list/entry."},
		{Name: "row", Type: schema.String(64), Help: "The row's id in that object."},
		{Name: "field", Type: schema.String(64), Help: "The setting that holds it."},
		{Name: "value", Type: schema.String(256), Help: "The literal, as written."},
		{Name: "advice", Type: schema.String(1024), Help: "What it is inside or equal to, and what to use in its place."},
	},
}
