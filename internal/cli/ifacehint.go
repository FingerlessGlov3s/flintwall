package cli

import (
	"regexp"
	"strings"
)

// /interface is a view of every interface the kernel has, and holds no settings: each interface's are its type's own
// row. A write there (set, unset, enable, disable, comment, remove, or an edit) is refused with the exact command that
// does it, worked out from the interface's own row of the view, so the refusal is a way through and never a dead end
// (A-5053). The rule is the web UI's (ui/src/windows/ifaceedit.ts):
//   a row a config row names (owner static)        its type's menu, under the row's key (a port's default-name)
//   a PPP client's session (pppoe-client:x)         the client's menu, under its name
//   a port or a phone's tether with no row yet      its type's add, with the port's name filled in
//   the kernel's loopback, a container's host end,  no command: why, in words
//     an addon's link, a link made outside

// interfaceWrites are the words that write, and edit, which the CLI does not have and a person coming from the web UI types.
var interfaceWrites = map[string]bool{"set": true, "unset": true, "enable": true, "disable": true, "comment": true, "remove": true, "edit": true}

// ifaceKindAlias are kernel kinds whose settings are another type's.
var ifaceKindAlias = map[string]string{"ip6gre": "gre", "dummy": "loopback"}

// ifaceCreatable are types whose kernel interfaces no row names yet may be given one, and the key that names it.
var ifaceCreatable = map[string]string{"ethernet": "default-name", "usb-tether": "name"}

var clientOwner = regexp.MustCompile(`^(pppoe-client|l2tp-client):(.+)$`)

// interfaceWriteHint refuses a write at /interface, naming the command that makes it.
func (c *CLI) interfaceWriteHint(o *Object, cmd string, args []string) error {
	verb := cmd
	if verb == "edit" {
		verb = "set"
	}
	if len(args) == 0 || strings.Contains(args[0], "=") || strings.HasPrefix(args[0], "[") {
		return usageErr("/interface lists every interface the kernel has and holds no settings: %s an interface at its type's menu, such as /interface/ethernet %s <default-name> or /interface/vlan %s <name>. print shows each interface's type", verb, verb, verb)
	}
	name, rest := args[0], args[1:]
	rows, err := c.rowsOf(o, false)
	if err != nil {
		return err
	}
	var row map[string]any
	for _, r := range rows {
		if n, _ := r.Flat["name"].(string); n == name || r.ID == name {
			row = r.Flat
			break
		}
	}
	if row == nil {
		return usageErr("/interface: no interface %s", name)
	}
	str := func(k string) string { s, _ := row[k].(string); return s }
	typ, owner := str("type"), str("owner")
	if a := ifaceKindAlias[typ]; a != "" {
		typ = a
	}
	tail := ""
	if len(rest) > 0 {
		tail = " " + quoteArgs(rest)
	}
	at := func(path, sel string) error {
		return usageErr("/interface holds no settings: %s's are at %s. Run: %s %s %s%s", name, path, path, verb, schemaQuote(sel), tail)
	}
	if m := clientOwner.FindStringSubmatch(owner); m != nil && c.s.Objects["/interface/"+m[1]] != nil {
		return at("/interface/"+m[1], m[2])
	}
	if strings.HasPrefix(owner, "container/") {
		return usageErr("/interface holds no settings: %s is the host end of container %s's network, and its settings are the container's", name, strings.TrimPrefix(owner, "container/"))
	}
	if typ == "ppp" {
		for _, p := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
			if po := c.s.Objects[p]; po != nil && contains(c.rowNames(po), schemaQuote(name)) {
				return at(p, name)
			}
		}
		return usageErr("/interface holds no settings: %s is a PPP link that no PPPoE or L2TP client row names", name)
	}
	if typ == "loopback" && owner != "static" {
		return usageErr("/interface holds no settings: %s is the kernel's own loopback and has none; its addresses are under /ip/address and /ipv6/address", name)
	}
	path := "/interface/" + typ
	to := c.s.Objects[path]
	if typ == "" || to == nil || to.View {
		return usageErr("/interface holds no settings: %s is of type %s, which has no settings of its own on this box", name, typ)
	}
	sel := name
	if to.Key == "default-name" && str("default-name") != "" {
		sel = str("default-name")
	}
	switch {
	case owner == "static" || owner == "":
		return at(path, sel)
	case ifaceCreatable[typ] != "" && contains(c.rowNames(to), schemaQuote(sel)):
		// The view says no row, but the type has one under this key (a box whose status predates it, or a
		// row the candidate added): set it, never an add that fails E-UNIQUE (A-5482).
		return at(path, sel)
	case ifaceCreatable[typ] != "" && (owner == "kernel" || owner == "external"):
		key := ifaceCreatable[typ]
		switch cmd {
		case "set", "edit", "comment":
			return usageErr("%s has no settings row yet. Run: %s add %s=%s%s", name, path, key, schemaQuote(sel), tail)
		case "disable":
			return usageErr("%s has no settings row yet. Run: %s add %s=%s disabled=yes", name, path, key, schemaQuote(sel))
		default:
			return usageErr("%s has no settings row yet, so it has nothing to %s: it runs as the kernel brought it up. %s add %s=%s makes one", name, cmd, path, key, schemaQuote(sel))
		}
	case owner == "kernel":
		return usageErr("/interface holds no settings: %s is the kernel's own, and this box has no settings for it", name)
	case owner == "external":
		return usageErr("/interface holds no settings: %s was made outside Flintwall, which leaves it as it is", name)
	}
	return usageErr("/interface holds no settings: %s is made by %s, and its settings are there", name, owner)
}

func schemaQuote(s string) string { return quoteArgs([]string{s}) }

// isInterfaceWrite is a write asked of the /interface view.
func isInterfaceWrite(o *Object, cmd string) bool {
	return o != nil && o.View && o.Path == "/interface" && interfaceWrites[cmd]
}
